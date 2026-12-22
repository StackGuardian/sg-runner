package steps

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/utils/ptr"
)

// Labels on step pods and their Secrets (next to STEP_LABELS, which lose).
const (
	LabelComponent = "app.kubernetes.io/component"
	LabelRunner    = "sg-runner.stackguardian.io/runner"
	LabelRun       = "sg-runner.stackguardian.io/run"
	// LabelClaim is the request's claim, when it has one.
	LabelClaim    = "sg-runner.stackguardian.io/claim"
	ComponentStep = "step"
)

// Annotations on step pods: the request's raw values.
const (
	AnnotationOrg     = "sg-runner.stackguardian.io/org"
	AnnotationRun     = "sg-runner.stackguardian.io/run"
	AnnotationStepIdx = "sg-runner.stackguardian.io/step-idx"
	AnnotationName    = "sg-runner.stackguardian.io/name"
)

// ContainerName is the step pod's container.
const ContainerName = "step"

// The wrapper: the init container installs it from the broker's image into
// an emptyDir the step runs it from.
const (
	WrapperInitContainer = "sg-wrapper-install"
	WrapperVolume        = "sg-wrapper"
	WrapperDir           = "/sg-wrapper"
	WrapperPath          = WrapperDir + "/sg-step-wrapper"
	// WrapperSource is the wrapper in the broker's image.
	WrapperSource = "/sg-step-wrapper"
)

// AnnotationWrapped is "true" on a pod whose step runs under the wrapper,
// "false" (with AnnotationNotWrappedReason) on one that doesn't.
const (
	AnnotationWrapped          = "sg-runner.stackguardian.io/wrapped"
	AnnotationNotWrappedReason = "sg-runner.stackguardian.io/not-wrapped-reason"
)

// LabelOutcome is how a finished step ended, set once it's terminal.
const LabelOutcome = "sg-runner.stackguardian.io/outcome"

// Outcomes.
const (
	OutcomeSucceeded        = "succeeded"
	OutcomeApprovalRequired = "approval-required"
	OutcomeCompletedEarly   = "completed-early"
	OutcomeFailed           = "failed"
	OutcomeStopped          = "stopped"
)

// MaxEnvBytes caps the env's keys and values together (a Secret holds 1 MiB).
const MaxEnvBytes = 1_000_000

// StopSlack is added to a step's own timeout and START_TIMEOUT for the pod's
// activeDeadlineSeconds.
const StopSlack int64 = 300

// Mount is a directory of the run's workspace a step sees.
type Mount struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"readOnly"`

	// resolved is Source with its symbolic links resolved, below
	// WorkspacesDir, once Validate checked it ("" before, or when the
	// workspace isn't there yet): the pod's subPath.
	resolved string
}

// RegistryAuth is the credential for pulling a step's image.
type RegistryAuth struct {
	Registry string `json:"registry"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// Request is POST /v1/steps.
type Request struct {
	Name           string            `json:"name"`
	Org            string            `json:"org"`
	Run            string            `json:"run"`
	StepIdx        int               `json:"stepIdx"`
	Image          string            `json:"image"`
	Args           []string          `json:"args"`
	Env            map[string]string `json:"env"`
	Mounts         []Mount           `json:"mounts"`
	CPUShares      int64             `json:"cpuShares"`
	MemoryMiB      int64             `json:"memoryMiB"`
	RegistryAuth   *RegistryAuth     `json:"registryAuth"`
	TimeoutSeconds int64             `json:"timeoutSeconds"`
	// Claim is optional: a label value the step pod carries, which
	// POST /v1/runs/stop can narrow a run's steps by.
	Claim string `json:"claim"`
}

// Error is an API error: the response's status, reason and message.
type Error struct {
	Status  int    `json:"-"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Reason + ": " + e.Message }

// API error reasons.
const (
	ReasonInvalidRequest  = "InvalidRequest"
	ReasonInvalidMount    = "InvalidMount"
	ReasonInvalidEnv      = "InvalidEnv"
	ReasonEnvTooLarge     = "EnvTooLarge"
	ReasonNotFound        = "NotFound"
	ReasonKubernetesError = "KubernetesError"
)

func badRequest(reason, format string, a ...any) *Error {
	return &Error{Status: 400, Reason: reason, Message: fmt.Sprintf(format, a...)}
}

var envKeyRE = regexp.MustCompile(`^[-._a-zA-Z0-9]+$`)

// Validate checks a request against the contract; the error is an *Error.
func (c *Config) Validate(r *Request) error {
	if err := validateRun(r.Org, r.Run, r.Claim); err != nil {
		return err
	}
	if r.Image == "" || strings.ContainsAny(r.Image, " \t\r\n") {
		return badRequest(ReasonInvalidRequest, "image %q: want an image reference", r.Image)
	}
	if r.StepIdx < 0 || r.CPUShares < 0 || r.MemoryMiB < 0 || r.TimeoutSeconds < 0 {
		return badRequest(ReasonInvalidRequest, "stepIdx, cpuShares, memoryMiB and timeoutSeconds must not be negative")
	}
	if a := r.RegistryAuth; a != nil && a.Registry == "" {
		return badRequest(ReasonInvalidRequest, "registryAuth.registry is required")
	}

	size := 0
	for k, v := range r.Env {
		// Secret keys are also at most 253 characters.
		if !envKeyRE.MatchString(k) || len(validation.IsConfigMapKey(k)) > 0 {
			return badRequest(ReasonInvalidEnv, "env key %q: want [-._a-zA-Z0-9]+, at most 253 characters", k)
		}
		size += len(k) + len(v)
	}
	if size > MaxEnvBytes {
		return badRequest(ReasonEnvTooLarge, "env is %d bytes, over %d", size, MaxEnvBytes)
	}

	ws := c.RunWorkspace(r)
	if !strings.HasPrefix(ws, c.WorkspacesDir+"/") {
		return badRequest(ReasonInvalidRequest, "run workspace %s is outside %s", ws, c.WorkspacesDir)
	}
	targets := map[string]bool{}
	for _, m := range r.Mounts {
		src := path.Clean(m.Source)
		if !path.IsAbs(m.Source) || hasDotDot(m.Source) || !strings.HasPrefix(src, ws+"/") {
			return badRequest(ReasonInvalidMount, "mount source %s is outside the run's workspace %s", m.Source, ws)
		}
		dst := path.Clean(m.Target)
		if !path.IsAbs(m.Target) || dst == "/" {
			return badRequest(ReasonInvalidMount, "mount target %q: want an absolute path below /", m.Target)
		}
		if targets[dst] {
			return badRequest(ReasonInvalidMount, "mount target %s is used twice", dst)
		}
		targets[dst] = true
	}
	for i := range r.Mounts {
		resolved, err := c.resolveMount(ws, path.Clean(r.Mounts[i].Source))
		if err != nil {
			return err
		}
		r.Mounts[i].resolved = resolved
	}
	return nil
}

// validateRun checks a request's org, run and optional claim.
func validateRun(org, run, claim string) error {
	if org == "" || run == "" {
		return badRequest(ReasonInvalidRequest, "org and run are required")
	}
	if hasDotDot(org) || hasDotDot(run) {
		return badRequest(ReasonInvalidRequest, "org and run must not contain ..")
	}
	if msgs := validation.IsValidLabelValue(claim); len(msgs) > 0 {
		return badRequest(ReasonInvalidRequest, "claim %q: want a label value: %s", claim, strings.Join(msgs, "; "))
	}
	return nil
}

// resolveMount resolves a mount source's symbolic links on the broker's view
// of the workspace and refuses one that ends up outside the run's workspace
// ws; links that stay inside it are fine. ws itself must not be behind a link
// below WorkspacesDir: that could be another run's. Of a source that doesn't
// exist yet, its longest existing parent is resolved and the rest appended. It
// returns the resolved source below WorkspacesDir, for the pod's subPath: the
// kubelet then gets a path without links. Nothing is resolved ("") while ws
// doesn't exist.
func (c *Config) resolveMount(ws, source string) (string, error) {
	outside := func() error {
		return badRequest(ReasonInvalidMount, "mount source %s resolves outside the run's workspace %s", source, ws)
	}
	cannot := func(p string, err error) error {
		return badRequest(ReasonInvalidMount, "mount source %s: resolving %s: %v", source, p, err)
	}
	root, err := filepath.EvalSymlinks(filepath.FromSlash(c.WorkspacesDir))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", cannot(c.WorkspacesDir, err)
	}
	run, err := filepath.EvalSymlinks(filepath.FromSlash(ws))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", cannot(ws, err)
	}
	within := func(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+string(filepath.Separator)) }
	// Links above the root are fine, the run directory's own path has none:
	// one could lead to another run's.
	if want := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(ws, c.WorkspacesDir))); run != want {
		return "", badRequest(ReasonInvalidMount, "mount source %s: the run's workspace %s resolves to another directory", source, ws)
	}
	p, rest := source, ""
	for {
		resolved, err := filepath.EvalSymlinks(filepath.FromSlash(p))
		if err == nil {
			full := filepath.Join(resolved, filepath.FromSlash(rest))
			if !within(full, run) {
				return "", outside()
			}
			rel, err := filepath.Rel(root, full)
			if err != nil {
				return "", cannot(p, err)
			}
			return path.Join(c.WorkspacesDir, filepath.ToSlash(rel)), nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", cannot(p, err)
		}
		// A symbolic link whose target is missing can't be resolved.
		if fi, lerr := os.Lstat(filepath.FromSlash(p)); lerr == nil && fi.Mode()&fs.ModeSymlink != 0 {
			return "", badRequest(ReasonInvalidMount, "mount source %s: %s is a symbolic link to a missing path", source, p)
		}
		// ws exists: the walk ends there at the latest.
		rest, p = path.Join(path.Base(p), rest), path.Dir(p)
	}
}

// RunWorkspace is a request's run directory, as the controllers see it.
func (c *Config) RunWorkspace(r *Request) string {
	return path.Join(c.WorkspacesDir, r.Org, r.Run)
}

// mountSubPath is a validated mount's subPath: of its resolved source when
// Validate resolved it.
func (c *Config) mountSubPath(m Mount) string {
	if m.resolved != "" {
		return c.subPath(m.resolved)
	}
	return c.subPath(m.Source)
}

// subPath is where a validated mount source is inside the workspace claim.
func (c *Config) subPath(source string) string {
	rel := strings.TrimPrefix(path.Clean(source), c.WorkspacesDir+"/")
	if c.WorkspaceSubPathPrefix == "" {
		return rel
	}
	return path.Join(c.WorkspaceSubPathPrefix, rel)
}

const idAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

// NewID is a step id (and pod name): `<runner pod>-s-<8 random [a-z0-9]>`.
func (c *Config) NewID(random io.Reader) (string, error) {
	out := make([]byte, 0, 8)
	b := make([]byte, 16)
	for len(out) < 8 {
		if _, err := io.ReadFull(random, b); err != nil {
			return "", err
		}
		for _, x := range b {
			// Rejection sampling: 252 is the largest multiple of 36 below 256.
			if x < 252 && len(out) < 8 {
				out = append(out, idAlphabet[x%36])
			}
		}
	}
	return c.RunnerPodName + "-s-" + string(out), nil
}

// idRE matches the ids of this runner's steps.
func (c *Config) idRE() *regexp.Regexp {
	return regexp.MustCompile(`^` + regexp.QuoteMeta(c.RunnerPodName) + `-s-[a-z0-9]{8}$`)
}

// EnvSecretName and PullSecretName are a step's Secrets.
func EnvSecretName(id string) string  { return id + "-env" }
func PullSecretName(id string) string { return id + "-pull" }

// RunLabel is a label value for a run: its sanitized id, cut to fit, and a
// short hash of org and run so cut or sanitized ids stay apart.
func RunLabel(org, run string) string {
	sum := sha256.Sum256([]byte(org + run))
	hash := hex.EncodeToString(sum[:4])
	var b strings.Builder
	for _, r := range run {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	// Label values start and end alphanumeric.
	notAlnum := func(r rune) bool { return r == '-' || r == '_' || r == '.' }
	text := strings.TrimLeftFunc(b.String(), notAlnum)
	if n := validation.LabelValueMaxLength - len(hash) - 1; len(text) > n {
		text = text[:n]
	}
	text = strings.TrimRightFunc(text, notAlnum)
	if text == "" {
		return hash
	}
	return text + "-" + hash
}

// labels are a step's pod and Secret labels.
func (c *Config) labels(r *Request) map[string]string {
	out := map[string]string{}
	for k, v := range c.StepLabels {
		out[k] = v
	}
	out[LabelComponent] = ComponentStep
	out[LabelRunner] = c.RunnerPodName
	out[LabelRun] = RunLabel(r.Org, r.Run)
	if r.Claim != "" {
		out[LabelClaim] = r.Claim
	} else {
		delete(out, LabelClaim)
	}
	return out
}

// meta is a step object's metadata, owned by the runner pod so it goes with
// it. blockOwnerDeletion stays unset: it would need delete rights on pods'
// finalizers.
func (c *Config) meta(name string, r *Request) metav1.ObjectMeta {
	return metav1.ObjectMeta{
		Name:      name,
		Namespace: c.Namespace,
		Labels:    c.labels(r),
		OwnerReferences: []metav1.OwnerReference{{
			APIVersion: "v1", Kind: "Pod", Name: c.RunnerPodName, UID: c.RunnerPodUID,
		}},
	}
}

// EnvSecret holds a step's env, loaded with envFrom.
func (c *Config) EnvSecret(id string, r *Request) *corev1.Secret {
	data := make(map[string][]byte, len(r.Env))
	for k, v := range r.Env {
		data[k] = []byte(v)
	}
	return &corev1.Secret{
		ObjectMeta: c.meta(EnvSecretName(id), r),
		Type:       corev1.SecretTypeOpaque,
		Data:       data,
	}
}

// PullSecret is the image pull Secret of a request with registryAuth, nil
// without.
func (c *Config) PullSecret(id string, r *Request) (*corev1.Secret, error) {
	a := r.RegistryAuth
	if a == nil {
		return nil, nil
	}
	cfg, err := json.Marshal(map[string]any{"auths": map[string]any{
		a.Registry: map[string]string{
			"username": a.Username,
			"password": a.Password,
			"auth":     base64.StdEncoding.EncodeToString([]byte(a.Username + ":" + a.Password)),
		},
	}})
	if err != nil {
		return nil, err
	}
	return &corev1.Secret{
		ObjectMeta: c.meta(PullSecretName(id), r),
		Type:       corev1.SecretTypeDockerConfigJson,
		Data:       map[string][]byte{corev1.DockerConfigJsonKey: cfg},
	}, nil
}

// PullPolicy is Always for a latest or absent tag, as Docker pulls those.
func PullPolicy(image string) corev1.PullPolicy {
	if strings.Contains(image, "@") {
		return corev1.PullIfNotPresent
	}
	name := image[strings.LastIndex(image, "/")+1:]
	i := strings.LastIndex(name, ":")
	if i < 0 || name[i+1:] == "latest" {
		return corev1.PullAlways
	}
	return corev1.PullIfNotPresent
}

// CPURequest is Docker CPU shares as a request: shares/1024 cores, in
// millicores rounded up, at least 1m.
func CPURequest(shares int64) resource.Quantity {
	m := (shares*1000 + 1023) / 1024
	if m < 1 {
		m = 1
	}
	return *resource.NewMilliQuantity(m, resource.DecimalSI)
}

// Wrap is how a step pod runs its command: Command (wrapCommand) runs it
// under the wrapper; without, Reason says why not and the image's own
// entrypoint runs.
type Wrap struct {
	Command []string
	Reason  string
}

// escape keeps the kubelet from expanding $(VAR) in a command or args, as
// Docker never does.
func escape(in []string) []string {
	var out []string
	for _, a := range in {
		out = append(out, strings.ReplaceAll(a, "$", "$$"))
	}
	return out
}

// Pod is a step's pod.
func (c *Config) Pod(id string, r *Request, withPullSecret bool, wrap Wrap) *corev1.Pod {
	meta := c.meta(id, r)
	meta.Annotations = map[string]string{
		AnnotationOrg:     r.Org,
		AnnotationRun:     r.Run,
		AnnotationStepIdx: strconv.Itoa(r.StepIdx),
		AnnotationName:    r.Name,
		AnnotationWrapped: "true",
	}
	command, args := escape(wrap.Command), escape(r.Args)
	if command != nil {
		args = nil
	} else {
		meta.Annotations[AnnotationWrapped] = "false"
		meta.Annotations[AnnotationNotWrappedReason] = wrap.Reason
	}

	res := corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceCPU: CPURequest(r.CPUShares)}}
	if r.MemoryMiB > 0 {
		mem := *resource.NewQuantity(r.MemoryMiB*1024*1024, resource.BinarySI)
		res.Requests[corev1.ResourceMemory] = mem
		res.Limits = corev1.ResourceList{corev1.ResourceMemory: mem}
	}

	var mounts []corev1.VolumeMount
	var volumes []corev1.Volume
	for _, m := range r.Mounts {
		mounts = append(mounts, corev1.VolumeMount{
			Name: "workspace", MountPath: path.Clean(m.Target), SubPath: c.mountSubPath(m), ReadOnly: m.ReadOnly,
		})
	}
	if len(mounts) > 0 {
		volumes = []corev1.Volume{{Name: "workspace", VolumeSource: corev1.VolumeSource{
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: c.WorkspaceClaim}}}}
	}

	var pullSecrets []corev1.LocalObjectReference
	if withPullSecret {
		pullSecrets = []corev1.LocalObjectReference{{Name: PullSecretName(id)}}
	}

	var initContainers []corev1.Container
	if command != nil {
		for _, name := range c.BrokerImagePullSecrets {
			pullSecrets = append(pullSecrets, corev1.LocalObjectReference{Name: name})
		}
		volumes = append(volumes, corev1.Volume{Name: WrapperVolume, VolumeSource: corev1.VolumeSource{
			EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: ptr.To(resource.MustParse("64Mi"))}}})
		mounts = append(mounts, corev1.VolumeMount{Name: WrapperVolume, MountPath: WrapperDir, ReadOnly: true})
		initContainers = []corev1.Container{{
			Name:            WrapperInitContainer,
			Image:           c.BrokerImage,
			ImagePullPolicy: c.BrokerImagePullPolicy,
			Command:         []string{WrapperSource, "install", WrapperPath},
			VolumeMounts:    []corev1.VolumeMount{{Name: WrapperVolume, MountPath: WrapperDir}},
			Resources: corev1.ResourceRequirements{
				Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("10m"), corev1.ResourceMemory: resource.MustParse("16Mi")},
				Limits:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("64Mi")},
			},
			SecurityContext: &corev1.SecurityContext{
				RunAsNonRoot:             ptr.To(true),
				RunAsUser:                ptr.To[int64](65532),
				RunAsGroup:               ptr.To[int64](65532),
				AllowPrivilegeEscalation: ptr.To(false),
				ReadOnlyRootFilesystem:   ptr.To(true),
				Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
			},
		}}
	}

	pullPolicy := c.StepImagePullPolicy
	if pullPolicy == "" {
		pullPolicy = PullPolicy(r.Image)
	}

	var deadline *int64
	if r.TimeoutSeconds > 0 {
		deadline = ptr.To(r.TimeoutSeconds + int64(c.StartTimeout.Seconds()) + StopSlack)
	}

	return &corev1.Pod{
		ObjectMeta: meta,
		Spec: corev1.PodSpec{
			RestartPolicy:                 corev1.RestartPolicyNever,
			TerminationGracePeriodSeconds: ptr.To[int64](30),
			ActiveDeadlineSeconds:         deadline,
			AutomountServiceAccountToken:  ptr.To(false),
			EnableServiceLinks:            ptr.To(false),
			ImagePullSecrets:              pullSecrets,
			NodeSelector:                  c.StepNodeSelector,
			Tolerations:                   c.StepTolerations,
			// The workspace claim is the runner's, attached to its node.
			Affinity: &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{
				RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
					NodeSelectorTerms: []corev1.NodeSelectorTerm{{MatchFields: []corev1.NodeSelectorRequirement{{
						Key: "metadata.name", Operator: corev1.NodeSelectorOpIn, Values: []string{c.NodeName},
					}}}},
				},
			}},
			SecurityContext: &corev1.PodSecurityContext{
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			},
			InitContainers: initContainers,
			Containers: []corev1.Container{{
				Name:            ContainerName,
				Image:           r.Image,
				ImagePullPolicy: pullPolicy,
				Command:         command,
				Args:            args,
				// The wrapper leaves mapped exit codes here.
				TerminationMessagePath:   corev1.TerminationMessagePathDefault,
				TerminationMessagePolicy: corev1.TerminationMessageReadFile,
				EnvFrom: []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{
					LocalObjectReference: corev1.LocalObjectReference{Name: EnvSecretName(id)}}}},
				Resources:       res,
				VolumeMounts:    mounts,
				SecurityContext: &corev1.SecurityContext{Privileged: ptr.To(false)},
			}},
			Volumes: volumes,
		},
	}
}

package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/Infisical/infisical-merge/packages/xray"
	"github.com/fatih/color"
	"github.com/jedib0t/go-pretty/table"
	"github.com/posthog/posthog-go"
	"github.com/spf13/cobra"
)

const (
	xrayOutputFlow    = "flow"
	xrayOutputTree    = "tree"
	xrayOutputMermaid = "mermaid"
	xrayOutputSVG     = "svg"

	xrayFailOnWarning  = "warning"
	xrayFailOnCritical = "critical"

	// xrayProblemsExitCode is what --fail-on exits with, so a script can tell problems found apart from the
	// command failing (1).
	xrayProblemsExitCode = 2
	xrayTimeout          = 2 * time.Minute
)

var xrayOutputs = []string{xrayOutputFlow, xrayOutputTree, util.OUTPUT_FORMAT_JSON, util.OUTPUT_FORMAT_YAML, xrayOutputMermaid, xrayOutputSVG}

var kubernetesCmd = &cobra.Command{
	Use:     "kubernetes",
	Aliases: []string{"k8s"},
	Short:   "Inspect how Kubernetes clusters use Infisical",
	Long: `Inspect how Kubernetes clusters use Infisical, through the Infisical Kubernetes operator, External Secrets
Operator with its Infisical provider, and cert-manager with Infisical PKI issuers.

These commands use your kubeconfig, like kubectl, and need no Infisical login.`,
}

var kubernetesXrayCmd = &cobra.Command{
	Use:   "xray [namespace]",
	Short: "Map how Infisical secrets and certificates flow through a namespace, and what's wrong with them",
	Long: `Map how Infisical secrets and certificates reach the workloads of a namespace, and find what's wrong along
the way.

xray follows each flow from the Infisical resource that reads from Infisical (an InfisicalStaticSecret, an
ExternalSecret through an Infisical SecretStore, a cert-manager Certificate from an Infisical issuer) to the
Secret it writes and the Deployments, StatefulSets, DaemonSets and Ingresses that use it, including flows that
start in another namespace or at cluster scope. It reports:

  - resources that are failing, pending or stale
  - Secrets and ConfigMaps pods need that don't exist, or lack a key
  - workloads that read a refreshing Secret into environment variables but won't restart when it changes
  - pods still running old Secret values (with --secret-metadata)
  - Secrets written from Infisical that nothing in the namespace uses

Without a namespace, it lists the namespaces that use Infisical.

xray only lists resources. It never reads a Secret's or a ConfigMap's contents: pods are decoded into the names
of the Secrets and ConfigMaps they reference. It uses your kubeconfig, like kubectl, and needs no Infisical login.

The flowchart (-o flow, the default) is often wider than the terminal: pipe it to "less -S", or use -o tree.`,
	Example: `infisical kubernetes xray
infisical kubernetes xray payments
infisical kubernetes xray payments -o tree
infisical kubernetes xray payments --kube-context prod-eks --secret-metadata
infisical kubernetes xray payments -o json --fail-on critical
infisical kubernetes xray payments -o svg > payments.svg`,
	Args: cobra.MaximumNArgs(1),
	Run:  runKubernetesXray,
}

type xrayOptions struct {
	namespace      string
	output         string
	failOn         string
	kubeconfig     string
	kubeContext    string
	secretMetadata bool
	silent         bool
}

func xrayOptionsFrom(cmd *cobra.Command, args []string) (xrayOptions, error) {
	var opts xrayOptions
	if len(args) == 1 {
		opts.namespace = args[0]
	}
	flags := cmd.Flags()
	opts.output, _ = flags.GetString("output")
	opts.failOn, _ = flags.GetString("fail-on")
	opts.kubeconfig, _ = flags.GetString("kubeconfig")
	opts.kubeContext, _ = flags.GetString("kube-context")
	opts.secretMetadata, _ = flags.GetBool("secret-metadata")
	opts.silent, _ = flags.GetBool("silent")
	opts.output = strings.ToLower(opts.output)
	if opts.output == "" {
		opts.output = xrayOutputFlow
	}
	if !slices.Contains(xrayOutputs, opts.output) {
		return opts, errInvalidFlag("output", fmt.Sprintf("must be one of %s", strings.Join(xrayOutputs, ", ")))
	}
	if opts.failOn != "" && opts.failOn != xrayFailOnWarning && opts.failOn != xrayFailOnCritical {
		return opts, errInvalidFlag("fail-on", "must be warning or critical")
	}
	if opts.namespace != "" && !isKubernetesName(opts.namespace) {
		return opts, errInvalidNamespace(opts.namespace)
	}
	return opts, nil
}

// isKubernetesName checks a namespace is an RFC 1123 label before it goes into an API path.
func isKubernetesName(name string) bool {
	if len(name) == 0 || len(name) > 63 || name[0] == '-' || name[len(name)-1] == '-' {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// newXrayReader is swapped out in tests.
var newXrayReader = func(opts xrayOptions) (xray.Reader, error) {
	cluster, err := xray.NewCluster(xray.ClusterOptions{Kubeconfig: opts.kubeconfig, KubeContext: opts.kubeContext, SecretMetadata: opts.secretMetadata})
	if err != nil {
		return nil, err
	}
	if opts.namespace != "" {
		cluster.ScopeTo(opts.namespace)
	}
	return cluster, nil
}

func runKubernetesXray(cmd *cobra.Command, args []string) {
	opts, err := xrayOptionsFrom(cmd, args)
	if err != nil {
		exitWithError(cmd, err)
		return
	}
	reader, err := newXrayReader(opts)
	if err != nil {
		exitWithError(cmd, errKubeconfigInvalid(err))
		return
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), xrayTimeout)
	defer cancel()
	report, err := runXray(ctx, reader, opts, cmd.OutOrStdout(), cmd.ErrOrStderr())
	if err != nil {
		exitWithError(cmd, err)
		return
	}
	properties := posthog.NewProperties().Set("version", util.CLI_VERSION).Set("output", opts.output).
		Set("namespace", opts.namespace != "").Set("secretMetadata", opts.secretMetadata)
	if report.graph != nil {
		properties = properties.Set("nodes", report.nodes).Set("critical", report.count(xray.SevCrit)).
			Set("warnings", report.count(xray.SevWarn))
	}
	Telemetry.CaptureEvent("cli-command:kubernetes xray", properties)
	if report.fails(opts.failOn) {
		exitProcess(xrayProblemsExitCode)
	}
}

type xrayReport struct {
	context, namespace string
	graph              *xray.Graph
	notes              []string
	nodes              int
}

func (r xrayReport) count(sev int) int {
	n := 0
	for _, p := range r.graph.Problems(r.namespace) {
		if p.Problem.Sev == sev {
			n++
		}
	}
	return n
}

func (r xrayReport) fails(failOn string) bool {
	if r.graph == nil || failOn == "" {
		return false
	}
	critical, warnings := r.count(xray.SevCrit), r.count(xray.SevWarn)
	return critical > 0 || (failOn == xrayFailOnWarning && warnings > 0)
}

func runXray(ctx context.Context, reader xray.Reader, opts xrayOptions, stdout, stderr io.Writer) (xrayReport, error) {
	now := time.Now()
	kubeContext := util.SanitizeDisplay(reader.Context())
	if opts.namespace == "" {
		res, err := xray.Fetch(ctx, reader, now)
		if err != nil {
			return xrayReport{}, classifyKubernetesError(err, kubeContext)
		}
		return xrayReport{context: kubeContext}, writeXrayNamespaces(stdout, stderr, kubeContext, res, kindNotes(reader, res), opts)
	}
	res, graph, notes, err := xray.Inspect(ctx, reader, opts.namespace, now)
	if err != nil {
		return xrayReport{}, classifyKubernetesError(err, kubeContext)
	}
	report := xrayReport{context: kubeContext, namespace: opts.namespace, graph: graph, notes: xrayNotes(reader, res, notes, opts.silent)}
	layout := graph.Flow(opts.namespace)
	report.nodes = len(layout.Real)
	out := xrayWriter{report: report, layout: layout}
	switch opts.output {
	case util.OUTPUT_FORMAT_JSON, util.OUTPUT_FORMAT_YAML:
		text, err := util.FormatOutput(opts.output, out.document(), nil)
		if err != nil {
			return report, err
		}
		_, err = fmt.Fprintln(stdout, strings.TrimRight(text, "\n"))
		return report, err
	case xrayOutputMermaid:
		_, err = io.WriteString(stdout, graph.Mermaid(opts.namespace))
	case xrayOutputSVG:
		_, err = io.WriteString(stdout, layout.SVG(xrayTitle(report)))
	default:
		_, err = io.WriteString(stdout, out.text(opts.output))
	}
	for _, note := range report.notes {
		fmt.Fprintln(stderr, xrayDim.Sprint(note))
	}
	return report, err
}

func xrayTitle(r xrayReport) string {
	if r.context == "" {
		return r.namespace
	}
	return r.context + " / " + r.namespace
}

// kindNotes say which kinds couldn't be read, so a short list or chart isn't mistaken for a complete one.
func kindNotes(reader xray.Reader, res xray.Result) []string {
	var out []string
	unreadable := map[string][]string{}
	var reasons []string
	for _, k := range xray.Kinds {
		if err, ok := res.Errors[k.ID()]; ok {
			reason := firstLineOf(err.Error())
			var status *xray.StatusError
			if errors.As(err, &status) && status.Code == 403 {
				reason = "forbidden"
			}
			if unreadable[reason] == nil {
				reasons = append(reasons, reason)
			}
			unreadable[reason] = append(unreadable[reason], k.ID())
		}
	}
	for _, reason := range reasons {
		out = append(out, fmt.Sprintf("not read (%s): %s", reason, strings.Join(unreadable[reason], ", ")))
	}
	if cluster, ok := reader.(*xray.Cluster); ok {
		if scoped := cluster.ScopedKinds(); len(scoped) > 0 {
			out = append(out, fmt.Sprintf("no permission to list %s in every namespace: only this namespace's are shown", strings.Join(scoped, ", ")))
		}
	}
	return sanitizeNotes(out)
}

// xrayNotes say which checks couldn't run, so a short report isn't mistaken for a clean one. With --silent,
// the tip to pass --secret-metadata is left out; notes about what couldn't be read stay.
func xrayNotes(reader xray.Reader, res xray.Result, notes xray.Notes, silent bool) []string {
	out := kindNotes(reader, res)
	if notes.Pods != nil {
		out = append(out, "pods not readable, workloads not shown: "+firstLineOf(notes.Pods.Error()))
	} else if notes.Workloads != nil {
		out = append(out, "reload check off: workloads not readable")
	}
	if notes.Ingresses != nil {
		out = append(out, "Ingresses not readable, so Secrets used for Ingress TLS aren't linked to them and the unused-Secret check is off: "+firstLineOf(notes.Ingresses.Error()))
	}
	if notes.Events != nil {
		out = append(out, "events not readable, so missing Secrets are found from pod statuses only: "+firstLineOf(notes.Events.Error()))
	}
	switch {
	case errors.Is(notes.SecretMeta, xray.ErrSecretMetadataOff):
		if !silent {
			out = append(out, "stale-pod check off: pass --secret-metadata to compare pod start times with Secret changes")
		}
	case notes.SecretMeta != nil:
		out = append(out, "stale-pod check off: Secret metadata not readable: "+firstLineOf(notes.SecretMeta.Error()))
	}
	return sanitizeNotes(out)
}

func sanitizeNotes(notes []string) []string {
	for i := range notes {
		notes[i] = util.SanitizeDisplay(notes[i])
	}
	return notes
}

func firstLineOf(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	return s
}

func writeXrayNamespaces(stdout, stderr io.Writer, kubeContext string, res xray.Result, notes []string, opts xrayOptions) error {
	namespaces := xray.Namespaces(res.Resources)
	if opts.output == util.OUTPUT_FORMAT_JSON || opts.output == util.OUTPUT_FORMAT_YAML {
		if namespaces == nil {
			namespaces = []xray.NamespaceSummary{}
		}
		doc := map[string]any{"context": kubeContext, "namespaces": namespaces}
		if len(notes) > 0 {
			doc["notes"] = notes
		}
		text, err := util.FormatOutput(opts.output, doc, nil)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(stdout, strings.TrimRight(text, "\n"))
		return err
	}
	where := "the current context"
	if kubeContext != "" {
		where = "context " + kubeContext
	}
	var err error
	if len(namespaces) == 0 {
		_, err = fmt.Fprintf(stdout, "No Infisical resources in %s.\n", where)
	} else {
		t := table.NewWriter()
		t.SetStyle(table.StyleLight)
		t.AppendHeader(table.Row{"NAMESPACE", "RESOURCES", "FAILING", "PENDING", "USES"})
		for _, n := range namespaces {
			t.AppendRow(table.Row{n.Name, n.Resources, n.Failing, n.Pending, strings.Join(n.Kinds, ", ")})
		}
		_, err = fmt.Fprintln(stdout, t.Render())
	}

	for _, note := range notes {
		fmt.Fprintln(stderr, xrayDim.Sprint(note))
	}
	if len(namespaces) > 0 && !opts.silent {
		fmt.Fprintf(stderr, "To map one of the namespaces in %s, run: infisical kubernetes xray <namespace>\n", util.SanitizeDisplay(where))
	}
	return err
}

var (
	xrayBold   = color.New(color.Bold)
	xrayDim    = color.New(color.FgHiBlack)
	xrayRed    = color.New(color.FgRed)
	xrayGreen  = color.New(color.FgGreen)
	xrayYellow = color.New(color.FgYellow)
	xrayBlue   = color.New(color.FgBlue)
	xrayCyan   = color.New(color.FgCyan)
)

func paint(c *color.Color, s string) string {
	if c == nil || s == "" {
		return s
	}
	return c.Sprint(s)
}

func xrayHealthColor(h xray.Health, ok *color.Color) *color.Color {
	switch h {
	case xray.Failing:
		return xrayRed
	case xray.Pending:
		return xrayYellow
	}
	return ok
}

func xraySeverityColor(sev int) *color.Color {
	return map[int]*color.Color{xray.SevCrit: xrayRed, xray.SevWarn: xrayYellow, xray.SevInfo: xrayDim}[sev]
}

func xraySeverityName(sev int) string {
	return map[int]string{xray.SevCrit: "critical", xray.SevWarn: "warning", xray.SevInfo: "note"}[sev]
}

type xrayWriter struct {
	report xrayReport
	layout *xray.Layout
}

func (x xrayWriter) text(format string) string {
	var b strings.Builder
	b.WriteString(paint(xrayBold, "xray "+xrayTitle(x.report)))
	b.WriteString(paint(xrayDim, fmt.Sprintf("  %d node(s)", len(x.layout.Real))) + "\n\n")
	if len(x.layout.Real) == 0 {
		b.WriteString("Nothing in namespace " + x.report.namespace + " uses Infisical.\n")
		return b.String()
	}
	if format == xrayOutputTree {
		x.tree(&b)
	} else {
		x.flow(&b)
	}
	x.problems(&b)
	return b.String()
}

func (x xrayWriter) flow(b *strings.Builder) {
	for _, row := range x.layout.Render() {
		end := len(row)
		for end > 0 && row[end-1].Kind == xray.CellEmpty {
			end--
		}
		var run strings.Builder
		var current *color.Color
		flush := func() {
			b.WriteString(paint(current, run.String()))
			run.Reset()
		}
		for _, c := range row[:end] {
			style := x.cellColor(c)
			if style != current {
				flush()
				current = style
			}
			run.WriteRune(c.R)
		}
		flush()
		b.WriteString("\n")
	}
}

func (x xrayWriter) cellColor(c xray.Cell) *color.Color {
	if c.Box < 0 {
		if c.Kind == xray.CellEdge || c.Kind == xray.CellArrow {
			return xrayDim
		}
		return nil
	}
	n := x.layout.Boxes[c.Box].Node
	switch c.Kind {
	case xray.CellBorder:
		return xrayHealthColor(n.Health, map[int]*color.Color{xray.ClassResource: xrayBlue, xray.ClassData: xrayDim, xray.ClassConsumer: xrayCyan}[n.Class])
	case xray.CellKind:
		return xrayBold
	case xray.CellStatus:
		return xrayHealthColor(n.Health, xrayGreen)
	case xray.CellDetail:
		return xrayDim
	case xray.CellProblem:
		return xraySeverityColor(n.Worst())
	}
	return nil
}

func (x xrayWriter) tree(b *strings.Builder) {
	var walk func(t *xray.TreeNode, prefix string, last bool, depth int)
	walk = func(t *xray.TreeNode, prefix string, last bool, depth int) {
		n := t.Node
		branch, next := "", ""
		if depth > 0 {
			branch, next = "├── ", "│   "
			if last {
				branch, next = "└── ", "    "
			}
		}
		line := paint(xrayDim, prefix+branch) + paint(xrayBold, n.Kind) + " " + n.Ref()
		if t.Repeat {
			line += paint(xrayDim, "  ↑ shown above")
		} else {
			if n.Status != "" {
				line += "  " + paint(xrayHealthColor(n.Health, xrayGreen), n.Status)
			}
			detail := n.Detail
			if n.Res != nil && n.Health != xray.Healthy && n.Res.Message != "" {
				detail = strings.TrimSpace(detail + "  " + n.Res.Message)
			}
			if detail != "" {
				line += "  " + paint(xrayDim, detail)
			}
			for _, p := range n.Problems {
				line += "  " + paint(xraySeverityColor(p.Sev), "⚠ "+p.Text)
			}
		}
		b.WriteString(line + "\n")
		if t.Repeat {
			return
		}
		for i, c := range t.Children {
			walk(c, prefix+next, i == len(t.Children)-1, depth+1)
		}
	}
	for _, t := range x.report.graph.Tree(x.report.namespace) {
		walk(t, "", true, 0)
	}
}

func (x xrayWriter) problems(b *strings.Builder) {
	problems := x.report.graph.Problems(x.report.namespace)
	b.WriteString("\n")
	if len(problems) == 0 {
		b.WriteString(paint(xrayGreen, "No problems found.") + "\n")
		return
	}
	b.WriteString(paint(xrayBold, fmt.Sprintf("Problems (%d)", len(problems))) + "\n")
	for _, p := range problems {
		fmt.Fprintf(b, "  %s %s %s: %s\n", paint(xraySeverityColor(p.Problem.Sev), fmt.Sprintf("%-8s", xraySeverityName(p.Problem.Sev))), p.Node.Kind, p.Node.Ref(), p.Problem.Text)
	}
}

type xrayProblemJSON struct {
	Severity string `json:"severity"`
	Node     string `json:"node,omitempty"`
	Text     string `json:"text"`
}

type xrayNodeJSON struct {
	Key       string            `json:"key"`
	Kind      string            `json:"kind"`
	Namespace string            `json:"namespace,omitempty"`
	Name      string            `json:"name"`
	Class     string            `json:"class"`
	Health    string            `json:"health"`
	Status    string            `json:"status,omitempty"`
	Detail    string            `json:"detail,omitempty"`
	Problems  []xrayProblemJSON `json:"problems,omitempty"`
}

type xrayEdgeJSON struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type xrayDocument struct {
	Context   string            `json:"context"`
	Namespace string            `json:"namespace"`
	Nodes     []xrayNodeJSON    `json:"nodes"`
	Edges     []xrayEdgeJSON    `json:"edges"`
	Problems  []xrayProblemJSON `json:"problems"`
	Notes     []string          `json:"notes,omitempty"`
}

func (x xrayWriter) document() xrayDocument {
	doc := xrayDocument{Context: x.report.context, Namespace: x.report.namespace, Nodes: []xrayNodeJSON{}, Edges: []xrayEdgeJSON{},
		Problems: []xrayProblemJSON{}, Notes: x.report.notes}
	for _, i := range x.layout.Real {
		n := x.layout.Boxes[i].Node
		node := xrayNodeJSON{Key: n.Key, Kind: n.Kind, Namespace: n.Namespace, Name: n.Name, Status: n.Status, Detail: n.Detail,
			Class:  map[int]string{xray.ClassResource: "resource", xray.ClassData: "data", xray.ClassConsumer: "consumer"}[n.Class],
			Health: map[xray.Health]string{xray.Healthy: "healthy", xray.Pending: "pending", xray.Failing: "failing"}[n.Health]}
		for _, p := range n.Problems {
			node.Problems = append(node.Problems, xrayProblemJSON{Severity: xraySeverityName(p.Sev), Text: p.Text})
		}
		doc.Nodes = append(doc.Nodes, node)
	}
	for _, e := range x.layout.Edges {
		doc.Edges = append(doc.Edges, xrayEdgeJSON{x.layout.Boxes[e.From].Node.Key, x.layout.Boxes[e.To].Node.Key})
	}
	slices.SortFunc(doc.Edges, func(a, b xrayEdgeJSON) int {
		if c := strings.Compare(a.From, b.From); c != 0 {
			return c
		}
		return strings.Compare(a.To, b.To)
	})
	for _, p := range x.report.graph.Problems(x.report.namespace) {
		doc.Problems = append(doc.Problems, xrayProblemJSON{Severity: xraySeverityName(p.Problem.Sev), Node: p.Node.Key, Text: p.Problem.Text})
	}
	return doc
}

func addXrayFlags(cmd *cobra.Command) {
	cmd.Flags().StringP("output", "o", "", "output format: flow (default, a left-to-right flowchart), tree, json, yaml, mermaid or svg")
	cmd.Flags().String("fail-on", "", "exit with code 2 when problems of this severity or worse are found: warning or critical")
	cmd.Flags().String("kubeconfig", "", "path to the kubeconfig file (default: $KUBECONFIG, then ~/.kube/config)")
	cmd.Flags().String("kube-context", "", "kubeconfig context to use (default: the current context)")
	cmd.Flags().Bool("secret-metadata", false, "list the metadata (never the data) of the namespace's Secrets to find pods running old values; needs permission to list Secrets")
}

func init() {
	addXrayFlags(kubernetesXrayCmd)
	kubernetesCmd.AddCommand(kubernetesXrayCmd)
	RootCmd.AddCommand(kubernetesCmd)
}

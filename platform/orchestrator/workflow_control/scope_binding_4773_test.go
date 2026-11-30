// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package workflow_control

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"axonflow/platform/shared/tenantscope"
)

// #4773: the Postgres repository reads every row org-scoped from the
// context (queryScoped / rowScoped -> workflowOrgScope), and a handler's
// tenantscope.Bind does not put the scope on the context: the service does
// (bindWorkflowScope). Three methods did not, so on a real stack the
// checkpoint list and the checkpoint resume answered "workflow not found" for
// every workflow, and no approve/reject response projected its approval id.
// The mock repository ignores the scope, so no unit test saw it.

// scopedRepository is the mock with the Postgres repository's rule: a read
// with no bound scope finds nothing.
type scopedRepository struct{ *MockRepository }

func scopeBound(ctx context.Context) bool {
	_, err := tenantscope.FromContext(ctx)
	return err == nil
}

func (r scopedRepository) GetByID(ctx context.Context, id string) (*Workflow, error) {
	if !scopeBound(ctx) {
		return nil, ErrWorkflowNotFound
	}
	return r.MockRepository.GetByID(ctx, id)
}

func (r scopedRepository) ListCheckpoints(ctx context.Context, workflowID string) ([]Checkpoint, error) {
	if !scopeBound(ctx) {
		return nil, ErrWorkflowNotFound
	}
	return r.MockRepository.ListCheckpoints(ctx, workflowID)
}

func (r scopedRepository) GetLastResumableCheckpoint(ctx context.Context, workflowID string) (*Checkpoint, error) {
	if !scopeBound(ctx) {
		return nil, ErrWorkflowNotFound
	}
	return r.MockRepository.GetLastResumableCheckpoint(ctx, workflowID)
}

// Every checkpoint route, and the approval id an approve projects, read the
// workflow under the caller's bound scope.
func TestTheCheckpointReadsBindTheWorkflowScope(t *testing.T) {
	mock := NewMockRepository()
	svc := NewService(scopedRepository{mock}, &requesterCapture{}, nil)
	// A mirror, so the approval id is projected from the workflow's own row.
	svc.SetHITLMirrorResolver(&recordingMirrorResolver{})
	ctx := context.Background() // as the handlers pass it: no scope on it
	wf, err := svc.CreateWorkflow(ctx, &CreateWorkflowRequest{WorkflowName: "wf"}, "tenant-1", "org-1", "user-1", "client-1")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := svc.StepGate(ctx, wf.WorkflowID, "step-1", &StepGateRequest{StepName: "s", StepType: StepTypeLLMCall}, "tenant-1", "org-1", "user-1", "client-1"); err != nil {
		t.Fatalf("gate: %v", err)
	}
	list, err := svc.GetCheckpoints(ctx, wf.WorkflowID, "tenant-1", "org-1")
	if err != nil || list == nil || len(list.Checkpoints) == 0 {
		t.Fatalf("GetCheckpoints = %+v, %v; want the gate's checkpoint", list, err)
	}
	if _, err := svc.ResumeFromLastCheckpoint(ctx, wf.WorkflowID, "tenant-1", "org-1", ""); err != nil {
		t.Fatalf("ResumeFromLastCheckpoint: %v; want a resume", err)
	}
	if id := svc.CurrentApprovalID(ctx, wf.WorkflowID, "step-1", "tenant-1", "org-1"); id == "" {
		t.Fatal("CurrentApprovalID projected no id")
	}
	// The scope still refuses another tenant.
	if _, err := svc.GetCheckpoints(ctx, wf.WorkflowID, "tenant-2", "org-1"); err == nil {
		t.Fatal("another tenant listed the workflow's checkpoints")
	}
}

// THE CENSUS: every exported Service method that reads or writes through the
// repository binds the workflow scope first. A new one that does not fails
// here, before a real stack answers "workflow not found".
func TestEveryServiceMethodUsingTheRepositoryBindsTheScope(t *testing.T) {
	unscopedByDesign := map[string]bool{
		"GetWorkflowUnscoped": true, // the platform-admin read, explicitly unscoped
	}
	fset := token.NewFileSet()
	files, _ := filepath.Glob("*.go")
	var offenders []string
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || !fn.Name.IsExported() || fn.Body == nil {
				continue
			}
			star, ok := fn.Recv.List[0].Type.(*ast.StarExpr)
			if !ok {
				continue
			}
			if id, ok := star.X.(*ast.Ident); !ok || id.Name != "Service" {
				continue
			}
			body := string(src[fset.Position(fn.Body.Pos()).Offset:fset.Position(fn.Body.End()).Offset])
			if !strings.Contains(body, "s.repo.") {
				continue
			}
			checked++
			// A CALL, read from the syntax tree: a comment naming the function
			// is not a binding.
			binds := false
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "bindWorkflowScope" {
						binds = true
					}
				}
				return !binds
			})
			if !binds && !unscopedByDesign[fn.Name.Name] {
				offenders = append(offenders, f+": "+fn.Name.Name)
			}
		}
	}
	sort.Strings(offenders)
	if checked < 20 {
		t.Fatalf("the census read only %d repository-using methods; it has stopped seeing them", checked)
	}
	if len(offenders) > 0 {
		t.Fatalf("Service methods read the repository with no bound scope (on Postgres every such read answers not found):\n  %s", strings.Join(offenders, "\n  "))
	}
}

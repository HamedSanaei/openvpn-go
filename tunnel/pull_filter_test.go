package tunnel

import (
	"strings"
	"testing"
)

func TestPullFilterCopiesAndBounds(t *testing.T) {
	base := PushPolicy{RouteNoPull: true}
	rule, err := base.WithPullFilter(PushIgnore, strings.Repeat("a", 1024))
	if err != nil || !rule.RouteNoPull || rule == base {
		t.Fatal("valid boundary rule did not produce a new policy")
	}
	for _, prefix := range []string{"", "route,up", "route\n", "route\x00", "\xff", strings.Repeat("a", 1025)} {
		if got, err := rule.WithPullFilter(PushIgnore, prefix); err == nil || got != rule {
			t.Fatal("invalid prefix changed the policy")
		}
	}
	if got, err := rule.WithPullFilter(PushReject+1, "route"); err == nil || got != rule {
		t.Fatal("invalid action changed the policy")
	}
	for i := 1; i < 128; i++ {
		rule, err = rule.WithPullFilter(PushReject, "route")
		if err != nil {
			t.Fatal(err)
		}
	}
	if got, err := rule.WithPullFilter(PushIgnore, "dns"); err != ErrPullFilterLimit || got != rule {
		t.Fatal("rule limit not enforced")
	}
	if base.PullFilterAction([]byte("route a")) != PushAccept || rule.PullFilterAction([]byte("route a")) != PushReject {
		t.Fatal("derived policy modified its parent")
	}
}

func TestPullFilterBranches(t *testing.T) {
	base, err := (PushPolicy{}).WithPullFilter(PushIgnore, "route ")
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []PushAction{PushAccept, PushIgnore, PushReject} {
		t.Run("shared-policy", func(t *testing.T) {
			t.Parallel()
			p, err := base.WithPullFilter(action, "route")
			if err != nil || p.PullFilterAction([]byte("route 1")) != PushIgnore ||
				p.PullFilterAction([]byte("route-gateway 1")) != action {
				t.Fatal("policy branches do not preserve first-match order")
			}
		})
	}
}

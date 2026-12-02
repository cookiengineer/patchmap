package golang

import (
	"context"

	"github.com/cookiengineer/patchmap/internal/usage"
	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support"
)

// AnalyzeUsage implements support.UsageAnalyzer.
func (s *Support) AnalyzeUsage(ctx context.Context, repo *model.Repository, opts support.UsageOptions) (*model.UsageIndex, error) {
	return usage.New().Analyze(ctx, repo, opts)
}

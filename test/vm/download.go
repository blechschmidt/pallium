package vm

import (
	"context"

	"github.com/blechschmidt/pallium/dist"
)

// download is a file on the internet whose content is known in advance.
type download = dist.Download

// fetch returns the path of the downloaded file in the cache.
func (h *Harness) fetch(ctx context.Context, d download) (string, error) {
	return d.Fetch(ctx, h.path("downloads"), h.logf)
}

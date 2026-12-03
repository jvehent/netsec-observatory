package store

import (
	"io"

	"github.com/klauspost/compress/zstd"
)

func newZstdWriteCloser(w io.Writer) (io.WriteCloser, error) {
	return zstd.NewWriter(w, zstd.WithEncoderLevel(zstd.SpeedDefault))
}

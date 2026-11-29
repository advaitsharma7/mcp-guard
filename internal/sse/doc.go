// Package sse reads and writes Server-Sent Events streams as the Streamable
// HTTP transport uses them. The reader works on arbitrary chunking of the
// underlying stream: an event is returned only once its terminating blank line
// has arrived, so a split in the middle of a line or an event is harmless.
package sse

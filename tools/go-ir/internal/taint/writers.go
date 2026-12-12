package taint

import "github.com/appsec-review/go-ir/internal/tables"

// writerSinks lists the writes of text to a writer that may be, or wrap, a response writer: the methods of a
// gzip, zlib, flate or bufio writer, of any io.Writer or io.StringWriter, and the io copy functions. They are
// xss_write sinks under the response_writer condition, like fmt.Fprint. The writer is the receiver (writer_arg
// -1) or an argument; Emit decides, from where the writer comes, whether the flow is firm, unknown (it may hold
// a response writer) or dropped (a file, buffer, builder or hash).
//
// They live here and not in the catalog file because that file is shared with the degraded front end, which has
// no notion of a writer that wraps another.
func writerSinks(id calleeID) []tables.Row {
	row := func(args []int, writer int) []tables.Row {
		w := writer
		return []tables.Row{{Pkg: id.pkg, Name: id.name, Class: "xss_write", Args: args, When: whenWriter, WriterArg: &w}}
	}
	if id.recv == "" {
		if id.pkg == "io" {
			switch id.name {
			case "Copy", "CopyBuffer", "CopyN":
				return row([]int{1}, 0)
			}
		}
		return nil
	}
	var rows []tables.Row
	switch id.pkg + "." + id.recv + "." + id.name {
	case "bufio.Writer.Write", "compress/gzip.Writer.Write", "compress/zlib.Writer.Write", "compress/flate.Writer.Write",
		"io.Writer.Write", "bufio.Writer.WriteString", "io.StringWriter.WriteString":
		rows = row([]int{0}, writerIsRecv)
	}
	for i := range rows {
		r := id.recv
		rows[i].Recv = &r
	}
	return rows
}

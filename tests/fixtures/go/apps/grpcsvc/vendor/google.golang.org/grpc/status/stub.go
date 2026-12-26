package status

import "google.golang.org/grpc/codes"

type statusError struct {
	code codes.Code
	msg  string
}

func (e *statusError) Error() string { return e.msg }

func Error(c codes.Code, msg string) error { return &statusError{code: c, msg: msg} }

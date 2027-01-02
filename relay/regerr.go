// regErr carries an HTTP status with a registry-level error (400 by default, a specific status for
// the 403/404/409/507 cases).
package main

import (
	"fmt"
	"net/http"
)

type regErr struct {
	msg    string
	status int
}

func (e *regErr) Error() string { return e.msg }

func regErrorf(status int, format string, args ...any) *regErr {
	return &regErr{msg: fmt.Sprintf(format, args...), status: status}
}

// writeRegErr answers with a *regErr's own status (400 if unset), or 500 for anything else (a
// storage error, not a validation/business-rule one).
func writeRegErr(w http.ResponseWriter, err error) {
	if re, ok := err.(*regErr); ok {
		status := re.status
		if status == 0 {
			status = http.StatusBadRequest
		}
		http.Error(w, re.msg, status)
		return
	}
	http.Error(w, "storage error", http.StatusInternalServerError)
}

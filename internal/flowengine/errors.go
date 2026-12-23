package flowengine

import "errors"

var (
	ErrInvalidFlow     = errors.New("invalid flow")
	ErrMissingVariable = errors.New("undefined variable")
	ErrExecutionLimit  = errors.New("maximum executions reached")
	ErrRunNotFound     = errors.New("run not found")
)

func appendMessage(current, message string) string {
	if current == "" || current == message {
		return message
	}
	return current + "\n" + message
}

func failResult(result Result, err error) (Result, error) {
	result.OK = false
	result.Err = appendMessage(result.Err, err.Error())
	return result, err
}

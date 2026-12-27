package sysutil

import (
	"slices"
	"strings"
)

// SetVariables returns an environment in which the given variables have replaced those with the same names.
func SetVariables(env []string, variables ...string) []string {
	result := slices.Clone(env)
	for _, variable := range variables {
		name := variable[:strings.Index(variable, "=")+1]
		result = slices.DeleteFunc(result, func(other string) bool { return strings.HasPrefix(other, name) })
		result = append(result, variable)
	}
	return result
}

// Variable returns the value of a variable in an environment. If there is none, it is empty.
func Variable(env []string, name string) string {
	for _, entry := range slices.Backward(env) { // The last one counts.
		if value, found := strings.CutPrefix(entry, name+"="); found {
			return value
		}
	}
	return ""
}

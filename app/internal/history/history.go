// Package history groups the lines of history.log for showing.
package history

import (
	"regexp"
	"strconv"
	"strings"
)

var pid = regexp.MustCompile(`^(.{19}  "(?:[^"\\]|\\.)*") \(pid \d+\)`)

// Group returns the newest line of each kind first, with a count in front of repeated ones.
// Lines are alike when only the time and process number differ. Only lines containing
// only are kept, and at most max groups. The log itself is not changed.
func Group(lines []string, only string, max int) []string {
	var order []string
	newest := map[string]string{}
	count := map[string]int{}
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimRight(lines[i], "\r")
		if line == "" || !strings.Contains(line, only) {
			continue
		}
		key := pid.ReplaceAllString(line, "$1")
		if len(key) > 21 {
			key = key[21:] // the time
		}
		if count[key] == 0 {
			if len(order) == max {
				continue
			}
			order = append(order, key)
			newest[key] = line
		}
		count[key]++
	}
	out := make([]string, 0, len(order))
	for _, key := range order {
		line := newest[key]
		if count[key] > 1 {
			line = strconv.Itoa(count[key]) + "x  " + line
		}
		out = append(out, line)
	}
	return out
}

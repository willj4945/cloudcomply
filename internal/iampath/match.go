package iampath

import "strings"

// matchPattern reports whether value matches an IAM glob pattern, where *
// matches any run of characters and ? exactly one. IAM action names are
// case-insensitive; resource ARNs are not.
func matchPattern(pattern, value string, foldCase bool) bool {
	eq := func(a, b byte) bool {
		if foldCase {
			return lowerASCII(a) == lowerASCII(b)
		}
		return a == b
	}
	p, v := 0, 0
	star, mark := -1, 0
	for v < len(value) {
		switch {
		case p < len(pattern) && (pattern[p] == '?' || (pattern[p] != '*' && eq(pattern[p], value[v]))):
			p++
			v++
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, v
			p++
		case star >= 0:
			p = star + 1
			mark++
			v = mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

// IAM action names are ASCII, so folding without allocating is exact.
func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

// expandVariables resolves policy variables in a resource pattern for the
// principal being evaluated. Only ${aws:username} is knowable from IAM
// configuration alone; any other variable depends on the request, so it is
// widened to * and the match reported as conditional.
func expandVariables(pattern, username string) (expanded string, conditional bool) {
	if !strings.Contains(pattern, "${") {
		return pattern, false
	}
	var b strings.Builder
	for {
		i := strings.Index(pattern, "${")
		if i < 0 {
			b.WriteString(pattern)
			break
		}
		j := strings.Index(pattern[i:], "}")
		if j < 0 {
			b.WriteString(pattern)
			break
		}
		b.WriteString(pattern[:i])
		name := pattern[i+2 : i+j]
		if strings.EqualFold(name, "aws:username") && username != "" {
			b.WriteString(username)
		} else {
			b.WriteByte('*')
			conditional = true
		}
		pattern = pattern[i+j+1:]
	}
	return b.String(), conditional
}

package server

import (
	"bytes"
	"strings"
	"unicode"
)

// formatCSSSingleLine collapses CSS lines and whitespace into a single line while preserving all comments.
func formatCSSSingleLine(css []byte) []byte {
	if len(css) == 0 {
		return nil
	}
	lines := strings.Split(string(css), "\n")
	var sb strings.Builder
	sb.Grow(len(css))

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if sb.Len() > 0 {
			last := sb.String()[sb.Len()-1]
			// Avoid adding redundant spaces around punctuation
			if last != '{' && last != '}' && last != ';' && last != ':' && last != ',' {
				sb.WriteByte(' ')
			}
		}
		sb.WriteString(trimmed)
	}
	return []byte(sb.String())
}

type jsParserState int

const (
	stateNormal jsParserState = iota
	stateTemplate
	stateExpr
)

// formatJSSingleLine collapses JavaScript lines into a single line while preserving all comments.
// Single-line comments (// ...) are converted to block comments (/* ... */) so that subsequent
// statements are not commented out when collapsed into one line.
// Multi-line template literals (`...`) are tracked so that semicolons are never inserted into template text.
func formatJSSingleLine(js []byte) []byte {
	if len(js) == 0 {
		return nil
	}
	lines := strings.Split(string(js), "\n")
	var sb strings.Builder
	sb.Grow(len(js))

	var stack []jsParserState
	var exprDepths []int
	inSingle := false
	inDouble := false

	isTemplateText := func() bool {
		return len(stack) > 0 && stack[len(stack)-1] == stateTemplate
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		wasTemplateText := isTemplateText()

		// Convert single-line comments to block comments outside string and template literals
		if !wasTemplateText && !inSingle && !inDouble && len(stack) == 0 {
			if strings.HasPrefix(trimmed, "//") {
				commentContent := strings.TrimSpace(strings.TrimPrefix(trimmed, "//"))
				trimmed = "/* " + commentContent + " */"
			} else {
				trimmed = convertInlineJSComment(trimmed)
			}
		}

		if sb.Len() > 0 {
			prev := sb.String()
			lastNonSpace := byte(' ')
			for i := len(prev) - 1; i >= 0; i-- {
				if !unicode.IsSpace(rune(prev[i])) {
					lastNonSpace = prev[i]
					break
				}
			}

			firstChar := trimmed[0]
			noSemicolonBefore := wasTemplateText || firstChar == '`' || lastNonSpace == '`' ||
				firstChar == '}' || firstChar == ')' || firstChar == ']' ||
				firstChar == ',' || firstChar == '.' || firstChar == ':' || firstChar == '?' ||
				firstChar == ';' || strings.HasPrefix(trimmed, "else") || strings.HasPrefix(trimmed, "catch") ||
				strings.HasPrefix(trimmed, "finally") || strings.HasPrefix(trimmed, "while") ||
				strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "||") || strings.HasPrefix(trimmed, "&&")

			// If previous line does not end with a syntax delimiter, insert semicolon or space
			if !noSemicolonBefore &&
				lastNonSpace != '{' && lastNonSpace != '}' && lastNonSpace != ';' &&
				lastNonSpace != ',' && lastNonSpace != '(' && lastNonSpace != '[' &&
				lastNonSpace != ':' && lastNonSpace != '?' && lastNonSpace != '+' &&
				lastNonSpace != '-' && lastNonSpace != '=' && lastNonSpace != '*' &&
				lastNonSpace != '/' && lastNonSpace != '!' && lastNonSpace != '&' &&
				lastNonSpace != '|' && lastNonSpace != '>' && lastNonSpace != '<' &&
				lastNonSpace != '%' && lastNonSpace != '^' && lastNonSpace != '~' &&
				lastNonSpace != '`' {
				if !strings.HasSuffix(prev, "*/") {
					sb.WriteByte(';')
				} else {
					sb.WriteByte(' ')
				}
			} else {
				sb.WriteByte(' ')
			}
		}

		// Update parser state
		escaped := false
		for i := 0; i < len(trimmed); i++ {
			ch := trimmed[i]
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}

			if inSingle {
				if ch == '\'' {
					inSingle = false
				}
				continue
			}
			if inDouble {
				if ch == '"' {
					inDouble = false
				}
				continue
			}

			currState := stateNormal
			if len(stack) > 0 {
				currState = stack[len(stack)-1]
			}

			switch currState {
			case stateNormal:
				if ch == '\'' {
					inSingle = true
				} else if ch == '"' {
					inDouble = true
				} else if ch == '`' {
					stack = append(stack, stateTemplate)
				}
			case stateTemplate:
				if ch == '`' {
					stack = stack[:len(stack)-1]
				} else if ch == '$' && i+1 < len(trimmed) && trimmed[i+1] == '{' {
					i++
					stack = append(stack, stateExpr)
					exprDepths = append(exprDepths, 1)
				}
			case stateExpr:
				if ch == '\'' {
					inSingle = true
				} else if ch == '"' {
					inDouble = true
				} else if ch == '`' {
					stack = append(stack, stateTemplate)
				} else if ch == '{' {
					exprDepths[len(exprDepths)-1]++
				} else if ch == '}' {
					exprDepths[len(exprDepths)-1]--
					if exprDepths[len(exprDepths)-1] == 0 {
						stack = stack[:len(stack)-1]
						exprDepths = exprDepths[:len(exprDepths)-1]
					}
				}
			}
		}

		sb.WriteString(trimmed)
	}
	return []byte(sb.String())
}

// convertInlineJSComment safely converts trailing // comments to /* ... */ outside string literals.
func convertInlineJSComment(line string) string {
	inSingle := false
	inDouble := false
	inBacktick := false
	escaped := false

	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble && !inBacktick {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle && !inBacktick {
			inDouble = !inDouble
			continue
		}
		if ch == '`' && !inSingle && !inDouble {
			inBacktick = !inBacktick
			continue
		}
		if !inSingle && !inDouble && !inBacktick && i+1 < len(line) && ch == '/' && line[i+1] == '/' {
			// Found unquoted //
			before := strings.TrimRight(line[:i], " \t")
			comment := strings.TrimSpace(line[i+2:])
			return before + " /* " + comment + " */"
		}
	}
	return line
}

// indexTag returns the index of tag in line ignoring ASCII case, or -1. tag must be lower case and
// start with '<', which lets the search jump between the few '<' bytes of a line.
func indexTag(line []byte, tag string) int {
	for from := 0; ; {
		i := bytes.IndexByte(line[from:], '<')
		if i < 0 {
			return -1
		}
		from += i
		if len(line)-from < len(tag) {
			return -1
		}
		match := true
		for j := 1; j < len(tag); j++ {
			c := line[from+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != tag[j] {
				match = false
				break
			}
		}
		if match {
			return from
		}
		from++
	}
}

// formatHTMLSingleLine collapses HTML into a single line while preserving all comments (<!-- ... -->),
// respecting <pre> and <textarea> blocks, and minifying inline <script> and <style> sections.
func formatHTMLSingleLine(html []byte) []byte {
	if len(html) == 0 {
		return nil
	}
	return appendHTMLSingleLine(make([]byte, 0, len(html)), html)
}

// inlineBlocks are the elements whose content has its own formatter.
var inlineBlocks = [...]struct {
	open, close string
	format      func([]byte) []byte
}{
	{"<script", "</script>", formatJSSingleLine},
	{"<style", "</style>", formatCSSSingleLine},
}

// appendHTMLSingleLine appends the single-line form of html to dst, which must be empty. It runs on
// every rendered page, so it works on the input in place instead of splitting it into strings.
func appendHTMLSingleLine(dst, html []byte) []byte {
	// verbatimEnd is the closing tag of the <pre>/<textarea> block being copied unchanged, if any.
	verbatimEnd := ""

nextLine:
	for pos, more := 0, true; more; {
		lineStart := pos
		line := html[pos:]
		if nl := bytes.IndexByte(line, '\n'); nl >= 0 {
			line = line[:nl]
			pos += nl + 1
		} else {
			more = false
		}

		if verbatimEnd != "" {
			dst = append(dst, '\n')
			dst = append(dst, line...)
			if indexTag(line, verbatimEnd) >= 0 {
				verbatimEnd = ""
			}
			continue
		}
		if bytes.IndexByte(line, '<') < 0 {
			dst = appendHTMLPart(dst, bytes.TrimSpace(line))
			continue
		}
		for _, tag := range [...][2]string{{"<pre", "</pre>"}, {"<textarea", "</textarea>"}} {
			if indexTag(line, tag[0]) >= 0 && indexTag(line, tag[1]) < 0 {
				verbatimEnd = tag[1]
				if len(dst) > 0 {
					dst = append(dst, '\n')
				}
				dst = append(dst, line...)
				continue nextLine
			}
		}

		for _, block := range inlineBlocks {
			idx := indexTag(line, block.open)
			if idx < 0 {
				continue
			}
			tagEnd := bytes.IndexByte(line[idx:], '>')
			if tagEnd < 0 {
				continue
			}
			bodyStart := idx + tagEnd + 1

			if closeIdx := indexTag(line[idx:], block.close); closeIdx >= 0 {
				// The element opens and closes on this line
				if tagEnd >= closeIdx {
					continue
				}
				closeStart := idx + closeIdx
				closeEnd := closeStart + len(block.close)
				dst = appendHTMLPart(dst, bytes.TrimSpace(line[:idx]))
				dst = appendHTMLPart(dst, line[idx:bodyStart])
				dst = append(dst, block.format(line[bodyStart:closeStart])...)
				dst = appendHTMLPart(dst, line[closeStart:closeEnd])
				dst = appendHTMLPart(dst, bytes.TrimSpace(line[closeEnd:]))
				continue nextLine
			}

			// The element spans multiple lines: format everything up to its closing tag at once
			dst = appendHTMLPart(dst, bytes.TrimSpace(line[:idx]))
			dst = appendHTMLPart(dst, line[idx:bodyStart])
			blockStart := lineStart + bodyStart
			closeIdx := -1
			if more {
				closeIdx = indexTag(html[pos:], block.close)
			}
			if closeIdx < 0 {
				return dst // unterminated element: nothing after it is markup
			}
			closeIdx += pos
			dst = append(dst, block.format(html[blockStart:closeIdx])...)
			rest := html[closeIdx:]
			if nl := bytes.IndexByte(rest, '\n'); nl >= 0 {
				rest = rest[:nl]
				pos = closeIdx + nl + 1
			} else {
				more = false
			}
			dst = append(dst, rest...)
			continue nextLine
		}

		dst = appendHTMLPart(dst, bytes.TrimSpace(line))
	}
	return dst
}

func appendHTMLPart(dst, part []byte) []byte {
	if len(part) == 0 {
		return dst
	}
	if len(dst) > 0 {
		last, first := dst[len(dst)-1], part[0]
		if last != '>' && last != ' ' && first != '<' && first != '>' {
			dst = append(dst, ' ')
		}
	}
	return append(dst, part...)
}

// formatXMLSingleLine collapses XML/SVG whitespace into a single line while preserving all comments.
func formatXMLSingleLine(xml []byte) []byte {
	if len(xml) == 0 {
		return nil
	}
	lines := strings.Split(string(xml), "\n")
	var sb strings.Builder
	sb.Grow(len(xml))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if sb.Len() > 0 {
			last := sb.String()[sb.Len()-1]
			first := trimmed[0]
			if last == '>' && first == '<' {
				sb.WriteString(trimmed)
				continue
			}
			if last != ' ' && first != ' ' {
				sb.WriteByte(' ')
			}
		}
		sb.WriteString(trimmed)
	}
	return bytes.TrimSpace([]byte(sb.String()))
}

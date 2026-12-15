package primitives

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"

	"joinery-agent/redact"
)

// Every script word's output is masked before it leaves this machine. There is
// no unmasked word and no switch to forget: a script's stdout and stderr are
// one stream, and beside the answer a script composed there can be whatever a
// program it ran printed, a PHP warning, or the platform's own error logger
// (one JSON line, with the request and the visitor's address in it).
//
// What a word may keep, it DECLARES (ScriptSpec.Keep), and a declaration is
// narrow on purpose:
//
//   - Lines: whole-line patterns, name and value shape together, never a
//     prefix. A prefix could be met by a line another program printed.
//   - Answer: the places in the word's own JSON answer whose values are, by
//     design, things the redactor masks (a fingerprint, a bind address, a DNS
//     record). The answer is the LAST line that is a JSON object carrying
//     every one of Answer.Keys. A place is a PATH from the top of the answer
//     (root_ssh.keys.fingerprint; an array is stepped through without a
//     name), never a bare field name: the same name somewhere else in the
//     answer is masked. Every string outside the declared paths is masked, so
//     a field added later is masked until it is declared, not sent until it
//     is noticed. A path may name a whole subtree.
//
// HOW. The output is cut at its kept lines and at its JSON lines. Each run of
// text between them is masked as one text (the redactor's key and value rules
// reach across a line break). A JSON line is never masked as text: it is
// rewritten name by name and value by value, so what leaves is still JSON
// whatever a rule cut (the database rules cut to the end of the line), and a
// string the redactor leaves alone leaves byte for byte. A NAME is masked as
// a value is: a script's own names are plain words and come back equal, and
// an object keyed by an address or a member's name does not.
type KeepSpec struct {
	Lines  []*regexp.Regexp
	Answer *AnswerSpec
}

// AnswerSpec names a word's JSON answer and what in it is kept.
type AnswerSpec struct {
	// Keys must all be top-level keys of the line for it to be the answer.
	// At least two, so that no single common word makes a line the answer
	// (TestScriptOutputKeepIsDeliberate).
	Keys []string
	// OrKeys is a second signature, for a word whose script answers in two
	// shapes (mailbox_status with a domain and without). Empty: none.
	OrKeys []string
	// Paths are dotted paths from the top of the answer. Everything at or
	// under one of them is kept. An array has no step of its own, and a step
	// written * stands for any one name (files.*.digest: the census names a
	// folder there).
	Paths []string
}

// capCut says where capOutput cut: the capped text is text[:headEnd], the
// notice, then text[tailStart:]. Carried from the cap itself, never found by
// searching for the notice, which a log can quote.
type capCut struct {
	headEnd   int
	tailStart int
}

// A JSON object on a line of its own, with the marker some scripts put in
// front of it (APPLY_RESULT: {...}, CENSUS={...}).
var jsonLinePattern = regexp.MustCompile(`^([A-Z][A-Z0-9_]*(?:=|: ))?(\{.*\})[ \t\r]*$`)

// maskOutput is the one place script output is masked. cut is where the cap
// cut the output, nil when it did not: a cut can split a shape (an address
// from its domain) so that no rule matches what is left of it.
func maskOutput(text string, keep *KeepSpec, cut *capCut) string {
	if text == "" {
		return text
	}
	if cut != nil {
		text = dropCutLines(text, *cut)
	}

	lines := strings.SplitAfter(text, "\n")
	const (
		kindText = iota
		kindKept
		kindJSON
	)
	kinds := make([]int, len(lines))
	objects := make([][2]string, len(lines)) // marker, object
	answer := -1
	for i, line := range lines {
		bare := strings.TrimRight(line, "\r\n")
		if keep != nil && matchesWhole(keep.Lines, bare) {
			kinds[i] = kindKept
			continue
		}
		m := jsonLinePattern.FindStringSubmatch(bare)
		if m == nil || !json.Valid([]byte(m[2])) {
			continue
		}
		kinds[i] = kindJSON
		objects[i] = [2]string{m[1], m[2]}
		if keep != nil && keep.Answer != nil &&
			(hasTopLevelKeys(m[2], keep.Answer.Keys) || hasTopLevelKeys(m[2], keep.Answer.OrKeys)) {
			answer = i
		}
	}

	var out, run strings.Builder
	flush := func() {
		if run.Len() > 0 {
			out.WriteString(redact.Text(run.String()))
			run.Reset()
		}
	}
	for i, line := range lines {
		switch kinds[i] {
		case kindText:
			run.WriteString(line)
		case kindKept:
			flush()
			out.WriteString(line)
		case kindJSON:
			flush()
			var kept [][]string
			if i == answer {
				for _, p := range keep.Answer.Paths {
					kept = append(kept, strings.Split(p, "."))
				}
			}
			bare := strings.TrimRight(line, "\r\n")
			out.WriteString(objects[i][0])
			out.WriteString(maskJSON(objects[i][1], kept))
			out.WriteString(line[len(bare):])
		}
	}
	flush()
	return out.String()
}

// keptLineMax bounds a kept line. The longest declared one is the recovery key
// report's, about 1,750 bytes with an X-Wing public key in it.
const keptLineMax = 2048

func matchesWhole(patterns []*regexp.Regexp, line string) bool {
	if len(line) > keptLineMax {
		return false
	}
	for _, p := range patterns {
		if loc := p.FindStringIndex(line); loc != nil && loc[0] == 0 && loc[1] == len(line) {
			return true
		}
	}
	return false
}

func hasTopLevelKeys(object string, keys []string) bool {
	if len(keys) == 0 {
		return false
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(object), &top); err != nil {
		return false
	}
	for _, k := range keys {
		if _, ok := top[k]; !ok {
			return false
		}
	}
	return true
}

// dropCutLines removes the half line on each side of the cap's cut.
func dropCutLines(text string, cut capCut) string {
	if cut.headEnd < 0 || cut.tailStart < cut.headEnd || cut.tailStart > len(text) {
		return text
	}
	head, notice, tail := text[:cut.headEnd], text[cut.headEnd:cut.tailStart], text[cut.tailStart:]
	if i := strings.LastIndexByte(head, '\n'); i >= 0 {
		head = head[:i+1]
	} else {
		head = ""
	}
	if i := strings.IndexByte(tail, '\n'); i >= 0 {
		tail = tail[i+1:]
	} else {
		tail = ""
	}
	return head + notice + tail
}

// maskJSON rewrites one JSON object, masking each NAME and each string VALUE
// that is not at or under a kept path, and leaving everything else as it was
// written: order, numbers, spacing, and every string the redactor does not
// change.
//
// A value under a credential's name (redact.CredentialName), at any depth
// below it, is masked whole, whatever it looks like: held apart from its
// name, a password has no shape.
func maskJSON(src string, kept [][]string) string {
	type frame struct {
		object    bool
		expectKey bool
		path      []string // of this container
		kept      bool     // this container is at or under a kept path
		secret    bool     // this container is under a credential's name
		nextPath  []string // of the value of the name just read
		nextKept  bool
		nextSec   bool
	}
	dec := json.NewDecoder(strings.NewReader(src))
	dec.UseNumber()
	var out strings.Builder
	var stack []*frame
	pos := int64(0)

	// Where does the value about to be read stand?
	here := func() (path []string, isKept, isSecret bool) {
		if len(stack) == 0 {
			return nil, false, false
		}
		top := stack[len(stack)-1]
		if top.object {
			return top.nextPath, top.nextKept, top.nextSec
		}
		return top.path, top.kept, top.secret // an array's members stand where it does
	}
	valueDone := func() {
		if len(stack) > 0 && stack[len(stack)-1].object {
			stack[len(stack)-1].expectKey = true
		}
	}
	rewrite := func(raw, masked string) {
		out.WriteString(raw[:strings.IndexByte(raw, '"')])
		out.WriteString(jsonString(masked))
	}

	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		end := dec.InputOffset()
		raw := src[pos:end]
		pos = end
		switch v := tok.(type) {
		case json.Delim:
			if v == '{' || v == '[' {
				path, k, sec := here()
				stack = append(stack, &frame{object: v == '{', expectKey: v == '{', path: path, kept: k, secret: sec})
			} else {
				stack = stack[:len(stack)-1]
				valueDone()
			}
			out.WriteString(raw)
		case string:
			if len(stack) > 0 && stack[len(stack)-1].object && stack[len(stack)-1].expectKey {
				top := stack[len(stack)-1]
				top.expectKey = false
				top.nextPath = append(append(make([]string, 0, len(top.path)+1), top.path...), v)
				top.nextKept = top.kept || pathKept(kept, top.nextPath)
				top.nextSec = top.secret || redact.CredentialName(v)
				if name := redact.Text(v); name != v && !top.nextKept {
					rewrite(raw, name)
				} else {
					out.WriteString(raw)
				}
				continue
			}
			_, k, sec := here()
			masked := v
			switch {
			case k:
			case sec && v != "":
				masked = redact.Mask
			default:
				masked = redact.Text(v)
			}
			if masked == v {
				out.WriteString(raw)
			} else {
				rewrite(raw, masked)
			}
			valueDone()
		default:
			// A number or a yes/no under a credential's name is a PIN or a
			// one-time code as easily as a count. null says nothing.
			if _, k, sec := here(); sec && !k && tok != nil {
				out.WriteString(raw[:len(raw)-len(strings.TrimLeft(raw, " \t\r\n:,"))])
				out.WriteString(jsonString(redact.Mask))
			} else {
				out.WriteString(raw)
			}
			valueDone()
		}
	}
	out.WriteString(src[pos:])
	return out.String()
}

// pathKept reports whether path is one of the kept paths, step for step.
func pathKept(kept [][]string, path []string) bool {
	for _, k := range kept {
		if len(k) != len(path) {
			continue
		}
		same := true
		for i := range k {
			if k[i] != "*" && k[i] != path[i] {
				same = false
				break
			}
		}
		if same {
			return true
		}
	}
	return false
}

// jsonString is s as a JSON string, with < and > left readable: a mask reads
// <ip>, not <ip>.
func jsonString(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimRight(b.String(), "\n")
}

// siteAgentKeyKeep is the one line a new site's install prints for the plane:
// the fingerprint of the key its agent made, which the join is approved by.
// The redactor masks any NAME_KEY=value.
var siteAgentKeyKeep = &KeepSpec{Lines: []*regexp.Regexp{
	regexp.MustCompile(`^SITE_AGENT_KEY=[0-9a-f]{16}$`),
}}

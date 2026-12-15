package redact

import "regexp"

// Database errors quote the data they failed on, and data has no shape the
// rest of this package can see: a name, a phone number and a password hash
// pass every pattern in redact.go. So the places PostgreSQL and psql put a
// row's values are cut by where they stand, not by what they look like.
//
// Each rule matches anywhere in a line: a PDO message carries ERROR and DETAIL
// on one line, and the site's error log wraps it in more text again.
//
// What is kept is what a diagnosis needs: the table, the column or key NAMES,
// the line of a COPY, the kind of error. What goes is every value.
//
// Several rules cut to the end of the line. That is deliberate (a statement
// has no end mark), and it is why a JSON answer is never masked as text: the
// script output masker (primitives/mask.go) masks a JSON line value by value.
var (
	// Key (usr_email)=(jane@example.org) already exists.
	// Key (a, b)=(1, x) is not present in table "t".
	// Key (lower(usr_email::text))=(jane) already exists.        (an expression index)
	// Key (room, during)=(Jane, [a,b)) conflicts with existing key (room, during)=(Bob, [c,d)).
	//
	// The column part runs to the first ")=(", whatever brackets it holds. The
	// value runs to one of PostgreSQL's own endings, or to the end of the line.
	keyValues = regexp.MustCompile(`(?m)((?:\bKey|\bexisting key) \([^\n]*?\)=\()([^\n]*?)(\) (?:already exists|is not present in table|is still referenced from table|conflicts with)|$)`)

	// CONTEXT:  COPY usr_users, line 5: "5	Jane	jane@example.org	..."
	// CONTEXT:  COPY usr_users, line 5, column usr_email: "jane@example.org"
	copyRow = regexp.MustCompile(`(COPY [A-Za-z0-9_."]+, line \d+(?:, column [A-Za-z0-9_."]+)?): [^\n]*`)

	// DETAIL:  Failing row contains (5, Jane, jane@example.org, ...).
	failingRow = regexp.MustCompile(`(Failing row contains) \([^\n]*`)

	// STATEMENT:  INSERT INTO usr_users VALUES (...)      (the server log)
	// QUERY:  SELECT ...                                  (a function's context)
	// LINE 1: INSERT INTO usr_users VALUES (...           (psql's echo)
	statementEcho = regexp.MustCompile(`\b(STATEMENT|QUERY):[^\n]*`)
	lineEcho      = regexp.MustCompile(`\b(LINE \d+:)[^\n]*`)

	// What the server writes with statement or slow-query logging on:
	// LOG:  statement: INSERT ...
	// LOG:  duration: 12.3 ms  execute <unnamed>: UPDATE ...
	// LOG:  duration: 0.1 ms  bind S_1/C_2: SELECT ...        parse <unnamed>: ...
	// The name after execute, bind and parse is one word, so "could not bind
	// IPv4 address ...: Address already in use" keeps its reason.
	loggedStatement = regexp.MustCompile(`\b(statement|(?:execute|bind|parse) (?:<unnamed>|[A-Za-z0-9_]+)(?:/[A-Za-z0-9_<>]+)?): [^\n]*`)

	// DETAIL:  parameters: $1 = 'jane@example.org', $2 = '...'
	// CONTEXT:  unnamed portal parameter $1 = 'Jane Doe'
	boundParameters = regexp.MustCompile(`\b(parameters?:?) \$\d+ = [^\n]*`)

	// invalid input syntax for type integer: "jane"
	// invalid input value for enum mood: "x"
	// date/time field value out of range: "31/31/2026"
	// malformed array literal: "jane"
	quotedAfterColon = regexp.MustCompile(`((?:invalid input (?:syntax for type|value for enum) [A-Za-z0-9_ ."\[\]]+?|value out of range|malformed [a-z]+ literal)): "[^\n]*`)

	// value "99999999999" is out of range for type integer
	valueOutOfRange = regexp.MustCompile(`\bvalue "[^"\n]*" (is out of range)`)

	// syntax error at or near "Doe"
	syntaxNear = regexp.MustCompile(`(syntax error at or near) "[^\n]*`)

	// DETAIL:  Token "Jane" is invalid.
	tokenInvalid = regexp.MustCompile(`\bToken "[^\n]*" (is invalid)`)

	// CONTEXT:  JSON data, line 1: {"name":"Jane...
	jsonData = regexp.MustCompile(`(JSON data, line \d+): [^\n]*`)
)

// databaseErrors cuts the values out of PostgreSQL's error text.
func databaseErrors(s string) string {
	s = keyValues.ReplaceAllStringFunc(s, func(m string) string {
		sub := keyValues.FindStringSubmatch(m)
		if sub[3] == "" {
			return sub[1] + "<value>)"
		}
		return sub[1] + "<value>" + sub[3]
	})
	s = copyRow.ReplaceAllString(s, "${1}")
	s = failingRow.ReplaceAllString(s, "${1} (<row>)")
	s = statementEcho.ReplaceAllString(s, "${1}: <statement>")
	s = lineEcho.ReplaceAllString(s, "${1} <statement>")
	s = loggedStatement.ReplaceAllString(s, "${1}: <statement>")
	s = boundParameters.ReplaceAllString(s, "${1} <values>")
	s = quotedAfterColon.ReplaceAllString(s, "${1}: <value>")
	s = valueOutOfRange.ReplaceAllString(s, "value <value> ${1}")
	s = syntaxNear.ReplaceAllString(s, "${1} <value>")
	s = tokenInvalid.ReplaceAllString(s, "Token <value> ${1}")
	s = jsonData.ReplaceAllString(s, "${1}: <value>")
	return s
}

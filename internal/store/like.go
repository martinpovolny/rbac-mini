package store

import "strings"

// LikeEscape is the ESCAPE clause for patterns built by ContainsPattern.
// Backslash is a plain character in SQLite and in Postgres string literals
// (standard_conforming_strings, the default), so the clause is portable.
const LikeEscape = ` ESCAPE '\'`

// ContainsPattern returns a LIKE pattern matching value as a literal
// substring: the backslash escape character, % and _ are escaped, so a filter
// such as cost_admin does not also match costXadmin. Use it with LikeEscape.
func ContainsPattern(value string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(value) + "%"
}

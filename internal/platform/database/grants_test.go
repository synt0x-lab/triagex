package database

import (
	"slices"
	"testing"
)

func TestExcessOf(t *testing.T) {
	t.Parallel()

	ok := []string{
		"GRANT USAGE ON *.* TO `triagex`@`%`",
		"GRANT SELECT, INSERT, UPDATE, DELETE ON `triagex`.* TO `triagex`@`%`",
		"GRANT SELECT (`id`, `name`), UPDATE (`name`) ON `triagex`.`users` TO `triagex`@`%`",
		"grant select on triagex.* to triagex@localhost",
	}
	excessive := []string{
		"GRANT ALL PRIVILEGES ON `triagex`.* TO `triagex`@`%`",
		"GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX ON `triagex`.* TO `triagex`@`%`",
		"GRANT SELECT, TRIGGER ON `triagex`.* TO `triagex`@`%`",
		"GRANT SELECT ON `triagex`.* TO `triagex`@`%` WITH GRANT OPTION",
		"GRANT SUPER ON *.* TO `triagex`@`%`",
		"GRANT `admin`@`%` TO `triagex`@`%`",
		"GRANT PROXY ON ``@`` TO `triagex`@`%`",
		"GRANT SYSTEM_USER,SET_USER_ID ON *.* TO `triagex`@`%`",
	}
	if got := excessOf(ok); len(got) != 0 {
		t.Errorf("excessOf(DML-only grants) = %q, want none", got)
	}
	got := excessOf(append(slices.Clone(ok), excessive...))
	if !slices.Equal(got, excessive) {
		t.Errorf("excessOf() =\n%q\nwant\n%q", got, excessive)
	}
}

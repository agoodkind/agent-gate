package trial

import "testing"

func TestChangeFolders(t *testing.T) {
	t.Parallel()

	changes := []folderChange{
		{from: "/work/app", to: "/copy", keep: nil},
		{
			from: "/tmp",
			to:   "/copy-tmp",
			keep: func(path string) bool { return path == "/tmp/real" },
		},
	}

	for text, want := range map[string]string{
		`python3 /work/app/a.py`:        `python3 /copy/a.py`,
		`cd "/work/app"; ls`:            `cd "/copy"; ls`,
		`ls /work/application /x/tmp/a`: `ls /work/application /x/tmp/a`,
		`cat /tmp/new /tmp/real/a`:      `cat /copy-tmp/new /tmp/real/a`,
		`ls /disk/work/app`:             `ls /disk/work/app`,
	} {
		if got := changeFolders(text, changes); got != want {
			t.Errorf("changeFolders(%q) = %q, want %q", text, got, want)
		}
	}
}

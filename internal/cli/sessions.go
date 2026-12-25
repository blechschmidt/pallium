package cli

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/blechschmidt/pallium/internal/config"
	"github.com/blechschmidt/pallium/internal/session"
)

func stopCommand() command {
	var name string
	var index int
	return command{
		name: "stop", help: "Stop a running session.",
		options:   []option{sessionOption(&index)},
		arguments: []argument{profileArgument(&name)},
		run: func(p *process) (int, error) {
			path, err := p.dirs.ProfilePath(name)
			if err != nil {
				return 0, err
			}
			return 0, explainMissing(session.Stop(context.Background(), p.dirs, config.FileLocation(path), index), path)
		},
	}
}

func listCommand() command {
	return command{
		name: "list", help: "List profiles.",
		run: func(p *process) (int, error) {
			profiles, err := session.Profiles(context.Background(), p.dirs)
			if err != nil {
				return 0, err
			}
			rows := [][]string{{"PROFILE", "SESSIONS"}}
			for _, profile := range profiles {
				rows = append(rows, []string{profile.Name, joinNumbers(profile.Sessions)})
			}
			_, err = fmt.Fprint(p.stdout, formatTable(rows))
			return 0, err
		},
	}
}

func joinNumbers(numbers []int) string {
	texts := make([]string, len(numbers))
	for i, number := range numbers {
		texts[i] = strconv.Itoa(number)
	}
	return strings.Join(texts, ", ")
}

// formatTable aligns the columns of a table.
func formatTable(rows [][]string) string {
	widths := make([]int, len(rows[0]))
	for _, row := range rows {
		for i, cell := range row {
			widths[i] = max(widths[i], len([]rune(cell)))
		}
	}
	var b strings.Builder
	for _, row := range rows {
		for i, cell := range row[:len(row)-1] {
			b.WriteString(cell + strings.Repeat(" ", widths[i]-len([]rune(cell))) + " | ")
		}
		b.WriteString(row[len(row)-1] + "\n")
	}
	return b.String()
}

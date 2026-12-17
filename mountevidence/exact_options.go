package mountevidence

import (
	"slices"
	"strings"
)

// ExactMountOptions is a diagnostic inventory, not backing-storage proof.
// Unlike Parse it matches only the named mount point, and retains the last
// visible record for a stacked mount, as used by container posture reporting.
type ExactMountOptions struct {
	mounts map[string]exactMount
}

type exactMount struct {
	filesystem string
	options    []string
}

func (m ExactMountOptions) Has(point, option, filesystem string) bool {
	fact, ok := m.mounts[point]
	return ok && (filesystem == "" || fact.filesystem == filesystem) && slices.Contains(fact.options, option)
}

func ParseExactMountOptions(data []byte) ExactMountOptions {
	result := ExactMountOptions{mounts: make(map[string]exactMount)}
	if len(data) > MaxMountInfo {
		return result
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		fields, separator := splitMountFields(line)
		if separator < 6 || separator+3 >= len(fields) {
			continue
		}
		point, err := unescape(fields[4])
		if err == nil {
			result.mounts[point] = exactMount{filesystem: fields[separator+1], options: strings.Split(fields[5], ",")}
		}
	}
	return result
}

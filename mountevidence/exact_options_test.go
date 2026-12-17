package mountevidence

import "testing"

func TestExactMountOptionsUseLastRecordWithoutInferringBacking(t *testing.T) {
	const records = `4 1 8:1 / /data ro - ext4 /dev/sda ro
5 1 8:2 / /data rw - ext4 /dev/sdb rw
6 1 0:1 / /cert - tmpfs
`
	options := ParseExactMountOptions([]byte(records))
	if !options.Has("/data", "rw", "ext4") || options.Has("/data", "ro", "") ||
		options.Has("/data/child", "rw", "") || options.Has("/cert", "rw", "tmpfs") {
		t.Fatal("diagnostic options did not use only exact, complete mount records")
	}
}

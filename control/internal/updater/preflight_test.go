package updater

import (
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// buildMinimalELF64 emits a minimal well-formed ELF64 little-endian object with
// the given e_type, e_machine and named sections so StaticPreflight can parse it
// with debug/elf without shelling out to a compiler.
func buildMinimalELF64(machine elf.Machine, sectionNames []string) []byte {
	const (
		ehdrSize = 64
		shdrSize = 64
	)
	shstrtab := []byte("\x00")
	nameOffsets := make([]uint32, 0, len(sectionNames)+1)
	for _, name := range sectionNames {
		nameOffsets = append(nameOffsets, uint32(len(shstrtab)))
		shstrtab = append(shstrtab, []byte(name)...)
		shstrtab = append(shstrtab, 0)
	}
	shstrOffset := uint32(len(shstrtab))
	shstrtab = append(shstrtab, []byte(".shstrtab\x00")...)

	shstrtabFileOffset := uint64(ehdrSize)
	sectionCount := 1 + len(sectionNames) + 1 // null + named + .shstrtab
	shoff := shstrtabFileOffset + uint64(len(shstrtab))
	totalSize := int(shoff) + sectionCount*shdrSize
	buf := make([]byte, totalSize)

	// ELF64 header
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_REL))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint64(buf[40:48], shoff)
	binary.LittleEndian.PutUint16(buf[52:54], ehdrSize)
	binary.LittleEndian.PutUint16(buf[58:60], shdrSize)
	binary.LittleEndian.PutUint16(buf[60:62], uint16(sectionCount))
	binary.LittleEndian.PutUint16(buf[62:64], uint16(sectionCount-1))

	copy(buf[shstrtabFileOffset:shoff], shstrtab)

	writeShdr := func(index int, name uint32, typ elf.SectionType, offset, size uint64) {
		base := int(shoff) + index*shdrSize
		binary.LittleEndian.PutUint32(buf[base:base+4], name)
		binary.LittleEndian.PutUint32(buf[base+4:base+8], uint32(typ))
		binary.LittleEndian.PutUint64(buf[base+24:base+32], offset)
		binary.LittleEndian.PutUint64(buf[base+32:base+40], size)
	}

	for index := range sectionNames {
		writeShdr(index+1, nameOffsets[index], elf.SHT_PROGBITS, shstrtabFileOffset, 0)
	}
	writeShdr(sectionCount-1, shstrOffset, elf.SHT_STRTAB, shstrtabFileOffset, uint64(len(shstrtab)))
	return buf
}

func TestStaticPreflightAcceptsEMBPFAndRejectsWrongEBPFMachine(t *testing.T) {
	t.Parallel()
	tree := t.TempDir()
	x86Static := buildMinimalELF64(elf.EM_X86_64, []string{".text"})
	bpfObj := buildMinimalELF64(elf.EM_BPF, []string{".text", "classifier", "lsm/socket_create"})

	files := map[string][]byte{
		"bin/gedefense-control":         x86Static,
		"bin/gedefense-access":          x86Static,
		"libexec/gedefense-core":        x86Static,
		"libexec/gedefense-cell-helper": x86Static,
		"lib/gedefense/gedefense-ebpf":  bpfObj,
	}
	for rel, content := range files {
		full := filepath.Join(tree, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, content, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	report := StaticPreflight(tree)
	if !report.Passed() {
		t.Fatalf("StaticPreflight rejected valid EM_BPF release tree: %v (%+v)", report.Error(), report.Checks)
	}

	// Regression guard: an x86_64 ELF placed at lib/gedefense/gedefense-ebpf must still fail closed.
	wrongMachineBPF := buildMinimalELF64(elf.EM_X86_64, []string{".text", "classifier", "lsm/socket_create"})
	if err := os.WriteFile(filepath.Join(tree, "lib/gedefense/gedefense-ebpf"), wrongMachineBPF, 0o644); err != nil {
		t.Fatal(err)
	}
	badReport := StaticPreflight(tree)
	if badReport.Passed() {
		t.Fatalf("StaticPreflight accepted non-BPF machine type for gedefense-ebpf: %+v", badReport.Checks)
	}
}

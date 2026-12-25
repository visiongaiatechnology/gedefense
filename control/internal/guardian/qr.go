// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package guardian

// Pure Go standard-library ISO/IEC 18004 QR Code encoder (Byte mode, ECC
// Level M, versions 1..20). Zero external dependencies, zero network access.
// Returns a quiet-zone-padded module matrix rendered on the client via SVG
// createElementNS rect nodes (CSP & Trusted-Types clean).

import (
	"errors"
	"strings"
)

type qrVersionSpec struct {
	dataCodewords int
	ecPerBlock    int
	blocksG1      int
	dataG1        int
	blocksG2      int
	dataG2        int
	alignment     []int
}

// ISO/IEC 18004 Table 9 — ECC Level M, Versions 1..20 (up to 666 bytes payload,
// comfortably holding our compact vgtg1:... pairing token).
var qrSpecsM = []qrVersionSpec{
	{}, // 0 unused
	{16, 10, 1, 16, 0, 0, nil},
	{28, 16, 1, 28, 0, 0, []int{6, 18}},
	{44, 26, 1, 44, 0, 0, []int{6, 22}},
	{64, 18, 2, 32, 0, 0, []int{6, 26}},
	{86, 24, 2, 43, 0, 0, []int{6, 30}},
	{108, 16, 4, 27, 0, 0, []int{6, 34}},
	{124, 18, 4, 31, 0, 0, []int{6, 22, 38}},
	{154, 22, 2, 38, 2, 39, []int{6, 24, 42}},
	{182, 22, 3, 36, 2, 37, []int{6, 26, 46}},
	{216, 26, 4, 43, 1, 44, []int{6, 28, 50}},
	{254, 30, 1, 50, 4, 51, []int{6, 30, 54}},
	{290, 22, 6, 36, 2, 37, []int{6, 32, 58}},
	{334, 22, 8, 37, 1, 38, []int{6, 34, 62}},
	{365, 24, 4, 40, 5, 41, []int{6, 26, 46, 66}},
	{415, 24, 5, 41, 5, 42, []int{6, 26, 48, 70}},
	{453, 28, 7, 45, 3, 46, []int{6, 26, 50, 74}},
	{507, 28, 10, 46, 1, 47, []int{6, 30, 54, 78}},
	{563, 26, 9, 43, 4, 44, []int{6, 30, 56, 82}},
	{627, 26, 3, 44, 11, 45, []int{6, 30, 58, 86}},
	{669, 26, 3, 41, 13, 42, []int{6, 34, 62, 90}},
}

var gfExp [512]byte
var gfLog [256]byte

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func rsGeneratorPoly(degree int) []byte {
	poly := []byte{1}
	for i := 0; i < degree; i++ {
		next := make([]byte, len(poly)+1)
		factor := gfExp[i]
		for j, coef := range poly {
			next[j] ^= coef
			next[j+1] ^= gfMul(coef, factor)
		}
		poly = next
	}
	return poly
}

func rsRemainder(data []byte, ecLen int) []byte {
	gen := rsGeneratorPoly(ecLen)
	rem := make([]byte, ecLen)
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[ecLen-1] = 0
		for j := 0; j < ecLen; j++ {
			rem[j] ^= gfMul(gen[j+1], factor)
		}
	}
	return rem
}

type bitWriter struct {
	bits []bool
}

func (w *bitWriter) write(value, count int) {
	for i := count - 1; i >= 0; i-- {
		w.bits = append(w.bits, ((value>>i)&1) != 0)
	}
}

// EncodeQR encodes data into an ISO/IEC 18004 QR Code (ECC M, byte mode) with
// a 4-module quiet zone around the symbol.
func EncodeQR(data []byte) (QRMatrix, error) {
	if len(data) == 0 {
		return QRMatrix{}, errors.New("qr payload is empty")
	}
	version := 0
	for v := 1; v < len(qrSpecsM); v++ {
		charCountBits := 8
		if v >= 10 {
			charCountBits = 16
		}
		capBits := qrSpecsM[v].dataCodewords * 8
		needed := 4 + charCountBits + len(data)*8
		if needed <= capBits {
			version = v
			break
		}
	}
	if version == 0 {
		return QRMatrix{}, errors.New("qr payload exceeds version 20 capacity")
	}
	spec := qrSpecsM[version]
	charCountBits := 8
	if version >= 10 {
		charCountBits = 16
	}
	var bw bitWriter
	bw.write(0x4, 4) // byte mode
	bw.write(len(data), charCountBits)
	for _, b := range data {
		bw.write(int(b), 8)
	}
	maxBits := spec.dataCodewords * 8
	terminator := 4
	if maxBits-len(bw.bits) < terminator {
		terminator = maxBits - len(bw.bits)
	}
	for i := 0; i < terminator; i++ {
		bw.bits = append(bw.bits, false)
	}
	for len(bw.bits)%8 != 0 {
		bw.bits = append(bw.bits, false)
	}
	codewords := make([]byte, 0, spec.dataCodewords)
	for i := 0; i < len(bw.bits); i += 8 {
		var val byte
		for j := 0; j < 8; j++ {
			val <<= 1
			if bw.bits[i+j] {
				val |= 1
			}
		}
		codewords = append(codewords, val)
	}
	pads := []byte{0xec, 0x11}
	for i := 0; len(codewords) < spec.dataCodewords; i++ {
		codewords = append(codewords, pads[i%2])
	}

	// Split into blocks and compute Reed-Solomon EC codewords.
	totalBlocks := spec.blocksG1 + spec.blocksG2
	dataBlocks := make([][]byte, 0, totalBlocks)
	ecBlocks := make([][]byte, 0, totalBlocks)
	offset := 0
	for i := 0; i < spec.blocksG1; i++ {
		blk := codewords[offset : offset+spec.dataG1]
		offset += spec.dataG1
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsRemainder(blk, spec.ecPerBlock))
	}
	for i := 0; i < spec.blocksG2; i++ {
		blk := codewords[offset : offset+spec.dataG2]
		offset += spec.dataG2
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsRemainder(blk, spec.ecPerBlock))
	}
	interleaved := make([]byte, 0, spec.dataCodewords+totalBlocks*spec.ecPerBlock)
	maxDataLen := spec.dataG1
	if spec.blocksG2 > 0 && spec.dataG2 > maxDataLen {
		maxDataLen = spec.dataG2
	}
	for i := 0; i < maxDataLen; i++ {
		for _, blk := range dataBlocks {
			if i < len(blk) {
				interleaved = append(interleaved, blk[i])
			}
		}
	}
	for i := 0; i < spec.ecPerBlock; i++ {
		for _, blk := range ecBlocks {
			interleaved = append(interleaved, blk[i])
		}
	}

	dim := version*4 + 17
	base := make([][]bool, dim)
	funcMod := make([][]bool, dim)
	for y := 0; y < dim; y++ {
		base[y] = make([]bool, dim)
		funcMod[y] = make([]bool, dim)
	}
	setFunc := func(x, y int, dark bool) {
		if x >= 0 && y >= 0 && x < dim && y < dim {
			base[y][x] = dark
			funcMod[y][x] = true
		}
	}
	drawFinder := func(ox, oy int) {
		for dy := -1; dy <= 7; dy++ {
			for dx := -1; dx <= 7; dx++ {
				dark := false
				if dx >= 0 && dx <= 6 && dy >= 0 && dy <= 6 {
					edge := dx == 0 || dx == 6 || dy == 0 || dy == 6
					center := dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4
					dark = edge || center
				}
				setFunc(ox+dx, oy+dy, dark)
			}
		}
	}
	drawFinder(0, 0)
	drawFinder(dim-7, 0)
	drawFinder(0, dim-7)
	// Timing patterns
	for i := 8; i < dim-8; i++ {
		setFunc(i, 6, i%2 == 0)
		setFunc(6, i, i%2 == 0)
	}
	// Alignment patterns
	align := spec.alignment
	for _, ay := range align {
		for _, ax := range align {
			if (ax == 6 && ay == 6) || (ax == 6 && ay == dim-7) || (ax == dim-7 && ay == 6) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					dark := dx == -2 || dx == 2 || dy == -2 || dy == 2 || (dx == 0 && dy == 0)
					setFunc(ax+dx, ay+dy, dark)
				}
			}
		}
	}
	// Reserve format info + dark module
	for i := 0; i <= 8; i++ {
		if i != 6 {
			setFunc(8, i, false)
			setFunc(i, 8, false)
		}
	}
	for i := 0; i < 8; i++ {
		setFunc(dim-1-i, 8, false)
		setFunc(8, dim-1-i, false)
	}
	setFunc(8, dim-8, true)
	// Version info for versions >= 7
	if version >= 7 {
		vbits := qrVersionInfoBits(version)
		for i := 0; i < 18; i++ {
			dark := ((vbits >> i) & 1) != 0
			r := i / 3
			c := dim - 11 + (i % 3)
			setFunc(c, r, dark)
			setFunc(r, c, dark)
		}
	}

	// Place data + EC bits in zigzag columns
	bitIdx := 0
	totalBits := len(interleaved) * 8
	up := true
	for x := dim - 1; x >= 1; x -= 2 {
		if x == 6 {
			x = 5
		}
		for step := 0; step < dim; step++ {
			y := step
			if up {
				y = dim - 1 - step
			}
			for dx := 0; dx < 2; dx++ {
				cx := x - dx
				if funcMod[y][cx] {
					continue
				}
				dark := false
				if bitIdx < totalBits {
					b := interleaved[bitIdx/8]
					dark = ((b >> (7 - (bitIdx % 8))) & 1) != 0
					bitIdx++
				}
				base[y][cx] = dark
			}
		}
		up = !up
	}

	// Evaluate all 8 masks and pick the lowest penalty score.
	bestScore := 1 << 30
	var bestGrid [][]bool
	for mask := 0; mask < 8; mask++ {
		grid := make([][]bool, dim)
		for y := 0; y < dim; y++ {
			grid[y] = make([]bool, dim)
			copy(grid[y], base[y])
			for x := 0; x < dim; x++ {
				if !funcMod[y][x] && qrMaskBit(mask, x, y) {
					grid[y][x] = !grid[y][x]
				}
			}
		}
		qrApplyFormatBits(grid, mask)
		score := qrPenalty(grid)
		if score < bestScore {
			bestScore = score
			bestGrid = grid
		}
	}

	const quiet = 4
	outSize := dim + 2*quiet
	rows := make([]string, outSize)
	blank := strings.Repeat("0", outSize)
	for i := 0; i < quiet; i++ {
		rows[i] = blank
		rows[outSize-1-i] = blank
	}
	for y := 0; y < dim; y++ {
		var sb strings.Builder
		sb.Grow(outSize)
		sb.WriteString("0000")
		for x := 0; x < dim; x++ {
			if bestGrid[y][x] {
				sb.WriteByte('1')
			} else {
				sb.WriteByte('0')
			}
		}
		sb.WriteString("0000")
		rows[y+quiet] = sb.String()
	}
	return QRMatrix{Version: version, Size: outSize, Rows: rows}, nil
}

func qrMaskBit(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (y/2+x/3)%2 == 0
	case 5:
		return (x*y)%2+(x*y)%3 == 0
	case 6:
		return ((x*y)%2+(x*y)%3)%2 == 0
	case 7:
		return ((x+y)%2+(x*y)%3)%2 == 0
	default:
		return false
	}
}

func qrFormatBits(mask int) int {
	// ECC Level M = 00
	data := mask
	rem := data << 10
	for i := 14; i >= 10; i-- {
		if (rem & (1 << i)) != 0 {
			rem ^= 0x537 << (i - 10)
		}
	}
	return ((data << 10) | rem) ^ 0x5412
}

func qrVersionInfoBits(version int) int {
	rem := version << 12
	for i := 17; i >= 12; i-- {
		if (rem & (1 << i)) != 0 {
			rem ^= 0x1f25 << (i - 12)
		}
	}
	return (version << 12) | rem
}

func qrApplyFormatBits(grid [][]bool, mask int) {
	dim := len(grid)
	bits := qrFormatBits(mask)
	bit := func(i int) bool { return ((bits >> i) & 1) != 0 }
	for i := 0; i <= 5; i++ {
		grid[8][i] = bit(i)
	}
	grid[8][7] = bit(6)
	grid[8][8] = bit(7)
	grid[7][8] = bit(8)
	for i := 9; i < 15; i++ {
		grid[14-i][8] = bit(i)
	}
	for i := 0; i < 8; i++ {
		grid[8][dim-1-i] = bit(i)
	}
	for i := 8; i < 15; i++ {
		grid[dim-15+i][8] = bit(i)
	}
}

func qrPenalty(grid [][]bool) int {
	n := len(grid)
	score := 0
	// Rule 1: runs of 5+
	for y := 0; y < n; y++ {
		run := 1
		for x := 1; x < n; x++ {
			if grid[y][x] == grid[y][x-1] {
				run++
				if run == 5 {
					score += 3
				} else if run > 5 {
					score++
				}
			} else {
				run = 1
			}
		}
	}
	for x := 0; x < n; x++ {
		run := 1
		for y := 1; y < n; y++ {
			if grid[y][x] == grid[y-1][x] {
				run++
				if run == 5 {
					score += 3
				} else if run > 5 {
					score++
				}
			} else {
				run = 1
			}
		}
	}
	// Rule 2: 2x2 blocks
	for y := 0; y < n-1; y++ {
		for x := 0; x < n-1; x++ {
			v := grid[y][x]
			if grid[y][x+1] == v && grid[y+1][x] == v && grid[y+1][x+1] == v {
				score += 3
			}
		}
	}
	// Rule 4: dark ratio balance
	dark := 0
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if grid[y][x] {
				dark++
			}
		}
	}
	total := n * n
	k := (dark*100)/total - 50
	if k < 0 {
		k = -k
	}
	score += (k / 5) * 10
	return score
}

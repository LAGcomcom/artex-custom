package main

import (
	"image"
	"image/png"
	"os"
	"unsafe"
)

type bitmapInfoHeader struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

type dib struct {
	hdc  uintptr
	hbmp uintptr
	old  uintptr
	bits unsafe.Pointer
	w, h int
}

func newDIB(w, h int) *dib {
	screen, _, _ := pGetDC.Call(0)
	hdc, _, _ := pCreateCompatibleDC.Call(screen)
	pReleaseDC.Call(0, screen)

	var hdr bitmapInfoHeader
	hdr.BiSize = uint32(unsafe.Sizeof(hdr))
	hdr.BiWidth = int32(w)
	hdr.BiHeight = -int32(h)
	hdr.BiPlanes = 1
	hdr.BiBitCount = 32

	var bits unsafe.Pointer
	hbmp, _, _ := pCreateDIBSection.Call(hdc, uintptr(unsafe.Pointer(&hdr)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if hbmp == 0 || bits == nil {
		pDeleteDC.Call(hdc)
		return nil
	}
	old, _, _ := pSelectObject.Call(hdc, hbmp)
	return &dib{hdc: hdc, hbmp: hbmp, old: old, bits: bits, w: w, h: h}
}

func (d *dib) free() {
	if d == nil {
		return
	}
	pSelectObject.Call(d.hdc, d.old)
	pDeleteObject.Call(d.hbmp)
	pDeleteDC.Call(d.hdc)
}

func (d *dib) meanLum() float64 {
	src := unsafe.Slice((*byte)(d.bits), d.w*d.h*4)
	var sum float64
	n := 0
	for i := 0; i+2 < len(src); i += 4 * 97 {
		b, g, r := float64(src[i]), float64(src[i+1]), float64(src[i+2])
		sum += 0.2126*r + 0.7152*g + 0.0722*b
		n++
	}
	if n == 0 {
		return 0
	}
	return sum / float64(n)
}

func (d *dib) image() *image.RGBA {
	src := unsafe.Slice((*byte)(d.bits), d.w*d.h*4)
	img := image.NewRGBA(image.Rect(0, 0, d.w, d.h))
	for y := 0; y < d.h; y++ {
		s := src[y*d.w*4 : (y+1)*d.w*4]
		dst := img.Pix[y*img.Stride : y*img.Stride+d.w*4]
		for x := 0; x < d.w; x++ {
			dst[x*4] = s[x*4+2]
			dst[x*4+1] = s[x*4+1]
			dst[x*4+2] = s[x*4]
			dst[x*4+3] = 255
		}
	}
	return img
}

// captureWindow 把窗口（含 WebView2 合成结果）截成 PNG。
// WebView2 走 DirectComposition，PrintWindow 常常只得到白屏，优先从屏幕按窗口矩形抓取。
func captureWindow(hwnd uintptr, path string) error {
	var wr rect
	pGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&wr)))
	w := int(wr.Right - wr.Left)
	h := int(wr.Bottom - wr.Top)
	if w <= 0 || h <= 0 {
		return os.ErrInvalid
	}
	pSetForegroundWindow.Call(hwnd)
	pBringWindowToTop.Call(hwnd)

	d := newDIB(w, h)
	if d == nil {
		return os.ErrInvalid
	}
	defer d.free()

	src, _, _ := pGetDC.Call(0)
	pBitBlt.Call(d.hdc, 0, 0, uintptr(w), uintptr(h), src, uintptr(int(wr.Left)), uintptr(int(wr.Top)), 0x00CC0020)
	pReleaseDC.Call(0, src)

	if d.meanLum() > 250 {
		pPrintWindow.Call(hwnd, d.hdc, 2)
	}

	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return png.Encode(f, d.image())
}

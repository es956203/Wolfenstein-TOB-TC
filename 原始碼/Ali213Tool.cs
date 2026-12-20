// ALI213 patch file tool: unpack/pack ali213.d12 / ali213.fnt
// Format: XOR scramble( [u32 rawSize] + XMem LZX native stream )
using System;
using System.IO;
using System.Collections.Generic;

static class Scramble {
    static uint R(byte[] s, int o) { return BitConverter.ToUInt32(s, o); }
    static void W(byte[] s, int o, uint v) { BitConverter.GetBytes(v).CopyTo(s, o); }
    static void Loop1(byte[] s, int half) { for (int k = 0; ; k++) { int d = half + 4 * k, src = half - 4 - 4 * k; W(s, d, R(s, src) ^ R(s, d)); if (!(4 + 4 * (k + 1) < half)) break; } }
    static void Loop2(byte[] s, int half) { for (int j = 0; ; j++) { int d = 4 * j, src = half + 4 * j; W(s, d, R(s, src) ^ R(s, d)); if (!(4 + 4 * (j + 1) < half)) break; } }
    public static byte[] Decrypt(byte[] b) { int size = b.Length; byte[] s = new byte[size + 8]; Array.Copy(b, s, size); int half = size / 2; if (half > 4) { Loop1(s, half); Loop2(s, half); } byte[] o = new byte[size]; Array.Copy(s, o, size); return o; }
    public static byte[] Encrypt(byte[] b) { int size = b.Length; byte[] s = new byte[size + 8]; Array.Copy(b, s, size); int half = size / 2; if (half > 4) { Loop2(s, half); Loop1(s, half); } byte[] o = new byte[size]; Array.Copy(s, o, size); return o; }
}

class BitReader {
    byte[] d; int p, end; uint buf; int left;
    public BitReader(byte[] data, int start, int len) { d = data; p = start; end = start + len; buf = 0; left = 0; }
    void Ensure(int n) { while (left < n) { uint w = 0; if (p + 1 < end) w = (uint)(d[p] | (d[p + 1] << 8)); p += 2; buf |= w << (16 - left); left += 16; } }
    // buf holds bits MSB-aligned in 32 bits
    public uint Peek(int n) { Ensure(n); return buf >> (32 - n); }
    public void Remove(int n) { buf <<= n; left -= n; }
    public uint Read(int n) { if (n == 0) return 0; uint v = Peek(n); Remove(n); return v; }
    public int Left { get { return left; } }
    public void AlignForUncompressed() { Ensure(16); if (left > 16) p -= 2; left = 0; buf = 0; }
    public byte ReadByte() { return d[p++]; }
    public int Pos { get { return p; } }
}

class Huff {
    public ushort[] table = new ushort[65536]; public byte[] lenOf;
    public byte[] lens;
    public Huff(int n) { lens = new byte[n]; }
    public void Build() {
        lenOf = new byte[65536];
        for (int i = 0; i < 65536; i++) { lenOf[i] = 0; }
        uint code = 0;
        for (int L = 1; L <= 16; L++) {
            for (int s = 0; s < lens.Length; s++) {
                if (lens[s] != L) continue;
                int shift = 16 - L; uint start = code << shift; uint cnt = 1u << shift;
                if (start + cnt > 65536) throw new Exception("bad huffman table");
                for (uint i = 0; i < cnt; i++) { table[start + i] = (ushort)s; lenOf[start + i] = (byte)L; }
                code++;
            }
            code <<= 1;
        }
    }
    public int Decode(BitReader br) { uint v = br.Peek(16); int L = lenOf[v]; if (L == 0) throw new Exception("bad huffman code"); br.Remove(L); return table[v]; }
}

class Lzx {
    public static bool Debug;
    static int[] extraBits = new int[52]; static uint[] posBase = new uint[52];
    static Lzx() { int j = 0; for (int i = 0; i < 52; i += 2) { extraBits[i] = extraBits[i + 1] = j; if (i != 0 && j < 17) j++; } uint b = 0; for (int i = 0; i < 52; i++) { posBase[i] = b; b += 1u << extraBits[i]; } }

    public static byte[] Decompress(byte[] src, int start, int len, int outSize, int windowBits) {
        int posnSlots = windowBits == 20 ? 42 : windowBits == 21 ? 50 : windowBits * 2;
        int mainElems = 256 + posnSlots * 8;
        Huff main = new Huff(mainElems), length = new Huff(249), aligned = new Huff(8), pre = new Huff(20);
        byte[] outp = new byte[outSize + 300];
        int pos = 0; uint R0 = 1, R1 = 1, R2 = 1; bool headerRead = false; int blockType = 0; int blockRemaining = 0, blockLength = 0;
        int ip = start, iend = start + len;
        while (ip < iend && pos < outSize) {
            int hi = src[ip++], lo = src[ip++]; int blockSize = (hi << 8) | lo; int frameSize = 0x8000;
            if (hi == 0xFF) { hi = lo; lo = src[ip++]; frameSize = (hi << 8) | lo; hi = src[ip++]; lo = src[ip++]; blockSize = (hi << 8) | lo; }
            if (blockSize == 0 || frameSize == 0) break;
            if (Debug) Console.WriteLine("chunk @" + (ip - start) + " frame=" + frameSize + " csize=" + blockSize + " out=" + pos + " bitsBefore");
            BitReader br = new BitReader(src, ip, blockSize);
            int togo = frameSize;
            if (!headerRead) { if (br.Read(1) != 0) { br.Read(16); br.Read(16); } headerRead = true; }
            while (togo > 0) {
                if (blockRemaining == 0) {
                    if (blockType == 3 && (blockLength & 1) != 0) br.ReadByte();
                    blockType = (int)br.Read(3); uint a = br.Read(16), b2 = br.Read(8); blockRemaining = blockLength = (int)((a << 8) | b2); if (Debug) Console.WriteLine("  block type=" + blockType + " len=" + blockLength + " at out=" + pos);
                    if (blockType == 2) { for (int i = 0; i < 8; i++) aligned.lens[i] = (byte)br.Read(3); aligned.Build(); }
                    if (blockType == 1 || blockType == 2) {
                        ReadLens(br, pre, main.lens, 0, 256); ReadLens(br, pre, main.lens, 256, mainElems); main.Build();
                        ReadLens(br, pre, length.lens, 0, 249); bool any = false; foreach (byte x in length.lens) if (x != 0) any = true; if (any) length.Build();
                    } else if (blockType == 3) {
                        br.AlignForUncompressed();
                        byte[] t = new byte[12]; for (int i = 0; i < 12; i++) t[i] = br.ReadByte();
                        R0 = BitConverter.ToUInt32(t, 0); R1 = BitConverter.ToUInt32(t, 4); R2 = BitConverter.ToUInt32(t, 8);
                    } else throw new Exception("bad block type " + blockType + " at out " + pos);
                }
                int thisRun = Math.Min(blockRemaining, togo); togo -= thisRun; blockRemaining -= thisRun;
                if (blockType == 3) { for (int i = 0; i < thisRun; i++) outp[pos++] = br.ReadByte(); thisRun = 0; }
                else {
                    while (thisRun > 0) {
                        int m = main.Decode(br);
                        if (m < 256) { outp[pos++] = (byte)m; thisRun--; continue; }
                        m -= 256; int ml = m & 7; if (ml == 7) ml += length.Decode(br); ml += 2;
                        int slot = m >> 3; uint off;
                        if (slot > 2) {
                            int extra = extraBits[slot];
                            if (blockType == 1) { off = slot != 3 ? posBase[slot] - 2 + br.Read(extra) : 1; }
                            else {
                                off = posBase[slot] - 2;
                                if (extra > 3) { off += br.Read(extra - 3) << 3; off += (uint)aligned.Decode(br); }
                                else if (extra == 3) off += (uint)aligned.Decode(br);
                                else if (extra > 0) off += br.Read(extra);
                                else off = 1;
                            }
                            R2 = R1; R1 = R0; R0 = off;
                        } else if (slot == 0) off = R0;
                        else if (slot == 1) { off = R1; R1 = R0; R0 = off; }
                        else { off = R2; R2 = R0; R0 = off; }
                        if (off > pos) throw new Exception("match before start at " + pos);
                        for (int i = 0; i < ml; i++) { outp[pos] = outp[pos - off]; pos++; }
                        thisRun -= ml;
                    }
                }
                if (thisRun < 0) { if (-thisRun > blockRemaining) throw new Exception("overrun"); blockRemaining -= -thisRun; togo -= -thisRun; if (togo < 0) togo = 0; }
            }
            ip += blockSize;
        }
        if (pos < outSize) throw new Exception("short output " + pos + "/" + outSize);
        byte[] r = new byte[outSize]; Array.Copy(outp, r, outSize); return r;
    }

    static void ReadLens(BitReader br, Huff pre, byte[] lens, int first, int last) {
        for (int i = 0; i < 20; i++) pre.lens[i] = (byte)br.Read(4);
        pre.Build();
        for (int x = first; x < last;) {
            int z = pre.Decode(br);
            if (z == 17) { int y = (int)br.Read(4) + 4; while (y-- > 0) lens[x++] = 0; }
            else if (z == 18) { int y = (int)br.Read(5) + 20; while (y-- > 0) lens[x++] = 0; }
            else if (z == 19) { int y = (int)br.Read(1) + 4; z = pre.Decode(br); z = lens[x] - z; if (z < 0) z += 17; while (y-- > 0) lens[x++] = (byte)z; }
            else { z = lens[x] - z; if (z < 0) z += 17; lens[x++] = (byte)z; }
        }
    }

    // LZX encoder that emits one *verbatim* block per 32KB frame containing only literals
    // (Huffman coded, no matches). The XMem decoder inside ali213.dll crashes on LZX
    // "uncompressed" blocks, but verbatim blocks are what the original patch files use.
    class BitWriter {
        List<byte> o = new List<byte>(); uint acc; int n;
        public void Write(uint v, int bits) {
            for (int i = bits - 1; i >= 0; i--) {
                acc = (acc << 1) | ((v >> i) & 1); n++;
                if (n == 16) { o.Add((byte)(acc & 0xFF)); o.Add((byte)(acc >> 8)); acc = 0; n = 0; }
            }
        }
        public byte[] Finish() { if (n > 0) Write(0, 16 - n); return o.ToArray(); }
    }

    // Huffman code lengths limited to maxLen; guarantees >= 2 used symbols (complete code)
    static byte[] CodeLengths(long[] freq, int maxLen) {
        int n = freq.Length; var f = (long[])freq.Clone();
        int used = 0; foreach (var x in f) if (x > 0) used++;
        for (int i = 0; used < 2 && i < n; i++) if (f[i] == 0) { f[i] = 1; used++; }
        while (true) {
            var lens = new byte[n];
            var nodes = new List<long[]>(); // {weight, id}
            var parent = new int[2 * n]; var w = new List<long>();
            var heap = new SortedSet<Tuple<long, int>>();
            int id = 0; var leafOf = new int[n];
            for (int i = 0; i < n; i++) if (f[i] > 0) { leafOf[i] = id; heap.Add(Tuple.Create(f[i], id)); id++; }
            for (int i = 0; i < parent.Length; i++) parent[i] = -1;
            while (heap.Count > 1) {
                var a = heap.Min; heap.Remove(a); var b = heap.Min; heap.Remove(b);
                parent[a.Item2] = id; parent[b.Item2] = id; heap.Add(Tuple.Create(a.Item1 + b.Item1, id)); id++;
            }
            int max = 0;
            for (int i = 0; i < n; i++) if (f[i] > 0) { int d = 0, x = leafOf[i]; while (parent[x] >= 0) { x = parent[x]; d++; } lens[i] = (byte)d; if (d > max) max = d; }
            if (max <= maxLen) return lens;
            for (int i = 0; i < n; i++) if (f[i] > 0) f[i] = (f[i] + 1) / 2; // flatten and retry
        }
    }
    static uint[] Codes(byte[] lens) {
        var codes = new uint[lens.Length]; uint code = 0;
        for (int L = 1; L <= 16; L++) { for (int s = 0; s < lens.Length; s++) if (lens[s] == L) codes[s] = code++; code <<= 1; }
        return codes;
    }
    // encode lens[first..last) as deltas against prev (decoder's stored lengths) with a pretree
    static void WriteLens(BitWriter bw, byte[] lens, byte[] prev, int first, int last) {
        var z = new int[last - first]; var pf = new long[20];
        for (int i = first; i < last; i++) { int v = (prev[i] - lens[i] + 17) % 17; z[i - first] = v; pf[v]++; }
        byte[] pl = CodeLengths(pf, 15); uint[] pc = Codes(pl);
        for (int i = 0; i < 20; i++) bw.Write(pl[i], 4);
        foreach (int v in z) bw.Write(pc[v], pl[v]);
        for (int i = first; i < last; i++) prev[i] = lens[i];
    }

    // One verbatim block covering the whole input (like the original ali213.fnt); the bit
    // stream is cut into a separate chunk at every 32KB of output. Starting a new block
    // exactly at a frame boundary makes the XMem decoder in ali213.dll crash.
    public static byte[] Compress(byte[] data, int windowBits = 17) {
        if (data.Length >= (1 << 24)) throw new Exception("data too large");
        int mainElems = 256 + windowBits * 2 * 8;
        var prevMain = new byte[mainElems]; var prevLen = new byte[249];
        var lenTree = new byte[249]; lenTree[0] = 1; lenTree[1] = 1; // complete, never used
        var freq = new long[256]; foreach (byte c in data) freq[c]++;
        var main = new byte[mainElems]; Array.Copy(CodeLengths(freq, 16), main, 256);
        uint[] codes = Codes(main);
        MemoryStream ms = new MemoryStream();
        for (int p = 0; p < data.Length; p += 0x8000) {
            int fs = Math.Min(0x8000, data.Length - p);
            var bw = new BitWriter();
            if (p == 0) {
                bw.Write(0, 1);                                   // no E8 translation
                bw.Write(1, 3);                                   // verbatim block
                bw.Write((uint)data.Length >> 8, 16); bw.Write((uint)data.Length & 0xFF, 8);
                WriteLens(bw, main, prevMain, 0, 256);
                WriteLens(bw, main, prevMain, 256, mainElems);
                WriteLens(bw, lenTree, prevLen, 0, 249);
            }
            for (int i = 0; i < fs; i++) { byte c = data[p + i]; bw.Write(codes[c], main[c]); }
            byte[] chunk = bw.Finish();
            int bs = chunk.Length;
            if (bs > 0xFFFF) throw new Exception("chunk too large");
            if (fs != 0x8000) { ms.WriteByte(0xFF); ms.WriteByte((byte)(fs >> 8)); ms.WriteByte((byte)fs); }
            ms.WriteByte((byte)(bs >> 8)); ms.WriteByte((byte)bs);
            ms.Write(chunk, 0, bs);
        }
        // XMem native streams end with a 5-byte zero trailer. The decoder in ali213.dll
        // starts with "remaining = size - 5"; without the trailer it reads past the end and crashes.
        for (int i = 0; i < 5; i++) ms.WriteByte(0);
        return ms.ToArray();
    }
}

static class Container {
    public static byte[] Unpack(byte[] file) {
        byte[] d = Scramble.Decrypt(file);
        int raw = BitConverter.ToInt32(d, 0);
        return Lzx.Decompress(d, 4, d.Length - 4, raw, 17);
    }
    public static byte[] Pack(byte[] raw) {
        byte[] c = Lzx.Compress(raw);
        byte[] d = new byte[c.Length + 4]; BitConverter.GetBytes(raw.Length).CopyTo(d, 0); c.CopyTo(d, 4);
        return Scramble.Encrypt(d);
    }
}

// d12 text: repeated [key \0 value \0 extra \0]
static class TextTable {
    public class Entry { public string Key, Value, Extra; }
    static readonly System.Text.UTF8Encoding U8 = new System.Text.UTF8Encoding(false);
    public static List<Entry> Parse(byte[] raw) {
        var list = new List<Entry>(); int p = 0;
        Func<string> next = () => { int s = p; while (p < raw.Length && raw[p] != 0) p++; string r = U8.GetString(raw, s, p - s); p++; return r; };
        while (p < raw.Length && raw[p] != 0) { var e = new Entry(); e.Key = next(); e.Value = next(); e.Extra = next(); list.Add(e); }
        return list;
    }
    public static byte[] Build(List<Entry> list) {
        var ms = new MemoryStream();
        foreach (var e in list) foreach (string s in new[] { e.Key, e.Value, e.Extra ?? "" }) { byte[] b = U8.GetBytes(s); ms.Write(b, 0, b.Length); ms.WriteByte(0); }
        return ms.ToArray();
    }
    public static string Esc(string s) { return s.Replace("\\", "\\\\").Replace("\r", "\\r").Replace("\n", "\\n").Replace("\t", "\\t"); }
    public static string Unesc(string s) {
        var sb = new System.Text.StringBuilder();
        for (int i = 0; i < s.Length; i++) {
            if (s[i] == '\\' && i + 1 < s.Length) { char c = s[++i]; sb.Append(c == 'n' ? '\n' : c == 'r' ? '\r' : c == 't' ? '\t' : c); }
            else sb.Append(s[i]);
        }
        return sb.ToString();
    }
    public static void WriteTxt(string path, List<Entry> list) {
        using (var w = new StreamWriter(path, false, new System.Text.UTF8Encoding(true))) {
            w.NewLine = "\r\n";
            foreach (var e in list) w.WriteLine(e.Key + "\t" + Esc(e.Value));
        }
    }
    public static List<Entry> ReadTxt(string path) {
        var list = new List<Entry>(); var seen = new HashSet<string>(); int ln = 0; var errs = new List<string>();
        foreach (string line0 in File.ReadAllLines(path, System.Text.Encoding.UTF8)) {
            ln++; string line = line0.TrimEnd('\r');
            if (line.Trim().Length == 0) continue;
            int t = line.IndexOf('\t');
            if (t < 0) { errs.Add("第 " + ln + " 行：找不到 Tab 分隔符號（鍵名和譯文之間必須是一個 Tab）"); continue; }
            string k = line.Substring(0, t).Trim(), v = line.Substring(t + 1);
            if (!k.StartsWith("#")) { errs.Add("第 " + ln + " 行：鍵名應該以 # 開頭：" + k); continue; }
            if (!seen.Add(k)) { errs.Add("第 " + ln + " 行：鍵名重複：" + k); continue; }
            list.Add(new Entry { Key = k, Value = Unesc(v), Extra = "" });
        }
        if (errs.Count > 0) throw new Exception("文本檔有錯誤：\r\n" + string.Join("\r\n", errs.GetRange(0, Math.Min(30, errs.Count))));
        return list;
    }
}

static class ZhConv {
    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    static extern int LCMapStringEx(string loc, uint flags, string src, int srcLen, System.Text.StringBuilder dst, int dstLen, IntPtr a, IntPtr b, IntPtr c);
    public static string ToTraditional(string s) {
        if (s.Length == 0) return s;
        var sb = new System.Text.StringBuilder(s.Length * 2 + 8);
        int n = LCMapStringEx("zh-TW", 0x04000000, s, s.Length, sb, sb.Capacity, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        return n > 0 ? sb.ToString(0, n) : s;
    }
}

// The Old Blood's ali213.dll uses a different .fnt layout from The New Order's:
// 45px-tall glyph cells (the original patch used a fixed 45x45 grid with glyphs centred).
//   x / width  = the glyph's own rectangle (what is sampled)
//   x2, y, y2  = the cell's top-left corner, height = 45 (cell height)
// Values mirror the original ALI213 Simplified Chinese patch for this game.
static class FontGen {
    const int TexW = 2048, TexH = 2304, Cell = 45;
    public static string PreviewPath;
    // Characters that also exist in the game's own Western font (Futura) are drawn by the game
    // with Futura's box (width/height/top/left/advance), sampling only our texture rectangle.
    // So for those we make our rectangle the same shape as Futura's box and draw the glyph inside
    // at the matching baseline/pen position; the game then scales it back to a normal look.
    //   WesternPath  = table exported from fonts/futura_com_medium/64_df.dat (cp w h top left skip)
    //   WesternScale = our texture pixels per Futura unit (calibrated in game)
    public static string WesternPath;
    public static float WesternScale = 0.6f;
    public static int MonoWestern = 0;      // slot width of every Latin glyph (px); 0 = same as the cell height. The game shows every Latin cell as an equal SQUARE (framed test 2026-12-05), so a square cell keeps letter shapes undistorted
    public static int WesternGap = 4;
    public static bool LatinFromFont = true; // plan D: Latin uses the Chinese font (needs the dll that borrows Ø for ASCII; Futura mode needs the 'L' build)
    public static bool PropWestern = true;  // ASCII gets proportional cells (needs the Method C patched ali213.dll; see 方法C_分析.txt)
    public static float WesternWiden = 0.25f; // fraction of the free slot width that narrow letters are widened into (user chose 2026-12-05)       // min empty px left in a slot, so wide letters keep a gap to neighbours
    public static int WesternEdge = 112;    // distance-field level treated as the glyph edge (lower = bolder; 128 = original Futura weight). Was 96; user asked for thinner Latin 2026-12-05. 設定.txt latinedge=N overrides
    public static bool Frames;   // diagnostic: outline every glyph rectangle (設定.txt fontframe=1)
    static Dictionary<int, int[]> LoadWestern() {
        var m = new Dictionary<int, int[]>();
        if (WesternPath == null || !File.Exists(WesternPath)) return m;
        foreach (string l in File.ReadAllLines(WesternPath, System.Text.Encoding.UTF8)) {
            if (l.StartsWith("#") || l.Trim() == "") continue;
            var p = l.Trim().Split(' '); if (p.Length < 8) continue;
            m[int.Parse(p[0])] = new[] { int.Parse(p[1]), int.Parse(p[2]), int.Parse(p[3]), int.Parse(p[4]), int.Parse(p[5]), int.Parse(p[6]), int.Parse(p[7]) };
        }
        return m;
    }
    // The game's own Futura glyph images (1024x1152, 8-bit distance field, from futura_com_medium/64_df.bimage).
    // Copying them into the Futura-shaped boxes makes Latin text look exactly like the English version.
    public static string WesternRawPath;
    static byte[] westRaw;
    // Horizontal ink extent of a Futura glyph inside its box (units from the box's left edge, end exclusive), or null.
    static int[] InkSpan(int[] fw) {
        if (westRaw == null && WesternRawPath != null && File.Exists(WesternRawPath)) westRaw = File.ReadAllBytes(WesternRawPath);
        if (westRaw == null || westRaw.Length < 1024 * 1152) return null;
        int min = int.MaxValue, max = -1;
        for (int x = 0; x < fw[0]; x++) for (int y = 0; y < fw[1]; y++) {
            int sx = fw[5] + x, sy = fw[6] + y; if (sx >= 1024 || sy >= 1152) continue;
            if (westRaw[sy * 1024 + sx] >= WesternEdge - 16) { if (x < min) min = x; if (x > max) max = x; }
        }
        return max < 0 ? null : new[] { min, max + 1 };
    }
    static System.Drawing.Bitmap LoadWesternImage() {
        if (WesternRawPath == null || !File.Exists(WesternRawPath)) return null;
        byte[] raw = File.ReadAllBytes(WesternRawPath); const int W = 1024, H = 1152;
        if (raw.Length < W * H) return null;
        var bmp = new System.Drawing.Bitmap(W, H, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
        var bd = bmp.LockBits(new System.Drawing.Rectangle(0, 0, W, H), System.Drawing.Imaging.ImageLockMode.WriteOnly, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
        byte[] px = new byte[bd.Stride * H];
        for (int y = 0; y < H; y++) for (int x = 0; x < W; x++) { byte v = raw[y * W + x]; int o = y * bd.Stride + x * 4; px[o] = v; px[o + 1] = v; px[o + 2] = v; px[o + 3] = 255; }
        System.Runtime.InteropServices.Marshal.Copy(px, 0, bd.Scan0, px.Length);
        bmp.UnlockBits(bd);
        return bmp;
    }

    public static void Generate(IEnumerable<string> texts, string fontSpec, float px, bool bold, string outDds, string outFntPacked) {
        var set = new SortedSet<int>();
        for (int c = 32; c < 127; c++) set.Add(c);
        for (int c = 0xA1; c <= 0xFF; c++) set.Add(c);
        foreach (int c in new[] { 0x2014, 0x2026, 0x2018, 0x2019, 0x201C, 0x201D, 0x3001, 0x3002, 0x300C, 0x300D, 0x300E, 0x300F, 0xFF01, 0xFF0C, 0xFF1A, 0xFF1B, 0xFF1F, 0xFF08, 0xFF09, 0xFFFD, 0x00B7, 0x2122 }) set.Add(c);
        foreach (string t in texts) for (int i = 0; i < t.Length; i++) {
            int cp = char.ConvertToUtf32(t, i); if (char.IsHighSurrogate(t[i])) i++;
            if (cp >= 32) set.Add(cp);
        }
        int rows = TexH / Cell;

        System.Drawing.FontFamily fam;
        if (File.Exists(fontSpec)) { var pfc = new System.Drawing.Text.PrivateFontCollection(); pfc.AddFontFile(fontSpec); fam = pfc.Families[0]; }
        else fam = new System.Drawing.FontFamily(fontSpec);
        var style = bold && fam.IsStyleAvailable(System.Drawing.FontStyle.Bold) ? System.Drawing.FontStyle.Bold : System.Drawing.FontStyle.Regular;
        var font = new System.Drawing.Font(fam, px, style, System.Drawing.GraphicsUnit.Pixel);
        float ascent = px * fam.GetCellAscent(style) / fam.GetEmHeight(style);
        // In the original texture the baseline sits ~37px below the cell top for a 34px font.
        float baseline = Cell / 2f + px * 0.43f;

        var bmp = new System.Drawing.Bitmap(TexW, TexH, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
        var g = System.Drawing.Graphics.FromImage(bmp);
        g.Clear(System.Drawing.Color.Black);
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
        var fmt = (System.Drawing.StringFormat)System.Drawing.StringFormat.GenericTypographic.Clone();
        fmt.FormatFlags |= System.Drawing.StringFormatFlags.MeasureTrailingSpaces | System.Drawing.StringFormatFlags.NoWrap | System.Drawing.StringFormatFlags.NoClip;

        var sbx = new System.Text.StringBuilder();
        sbx.Append("<?xml version=\"1.0\" ?>\n<font>\n");
        sbx.Append("\t<info face=\"" + fam.Name.Replace("\"", "") + "\" size=\"" + Cell + "\" bold=\"" + (style == System.Drawing.FontStyle.Bold ? 1 : 0) + "\" italic=\"0\" charset=\"\" unicode=\"1\" stretchH=\"100\" smooth=\"1\" aa=\"1\" padding=\"0,0,0,0\" spacing=\"0,0\"/>\n");
        sbx.Append("\t<common lineHeight=\"34\" base=\"9\" scaleW=\"" + TexW + "\" scaleH=\"" + TexH + "\" pages=\"1\" packed=\"0\" alphaChnl=\"0\" redChnl=\"3\" greenChnl=\"3\" blueChnl=\"3\"/>\n");
        sbx.Append("\t<pages>\n\t\t<page id=\"0\" file=\"TOB_font.dds\"/>\n\t</pages>\n");
        sbx.Append("\t<chars count=\"" + set.Count + "\">\n");
        var white = System.Drawing.Brushes.White;
        // Glyphs are packed left-to-right in 45px rows, each only as wide as itself (+2px gap),
        // so far more characters fit than with a fixed grid. x2 is set equal to x.
        int penX = 0, row = 0;
        var west = LoadWestern(); float r = WesternScale; var westImg = LoadWesternImage();
        var sdfRects = new List<System.Drawing.Rectangle>();
        int cjkW = Math.Max(1, Math.Min(Cell, (int)Math.Round(g.MeasureString("中", font, System.Drawing.PointF.Empty, fmt).Width)));
        float kx = (float)Cell / cjkW;
        foreach (int cp in set) {
            string s = char.ConvertFromUtf32(cp);
            int[] fw;
            if (LatinFromFont && west.ContainsKey(cp) && cp != 0x2014 && cp != 0x2026) {
                // Plan D (2026-12-05): Latin drawn with the same font as the Chinese text. The patched dll
                // gives ASCII glyphs the same height/top/left as non-ASCII ones (borrowed from Futura's Ø),
                // so vertical scale and baseline match the CJK cells exactly. CJK cells (adv wide) are shown
                // square in game, i.e. stretched by kx = Cell / CJK advance; stretch Latin by the same kx.
                //   ASCII     -> proportional cell = advance * kx (the dll sizes it by the cell's aspect)
                //   non-ASCII -> the dll forces a square, so a Cell-wide cell with the glyph centred
                bool propL = PropWestern && cp >= 0x20 && cp <= 0x7E;
                float advL = g.MeasureString(s, font, System.Drawing.PointF.Empty, fmt).Width, sxL = kx;
                int wl;
                if (propL) wl = Math.Max(1, (int)Math.Ceiling(advL * sxL));
                else { wl = Cell; if (advL * sxL > Cell) sxL = Cell / advL; }
                float ox = propL ? 0f : (wl - advL * sxL) / 2f;
                if (penX + wl > TexW) { penX = 0; row++; }
                if (row >= rows) throw new Exception("需要的字數 " + set.Count + " 超過字型貼圖容量，請減少罕用字或把字型調小");
                int lx = penX, ly = row * Cell; penX += wl + 2;
                var stL = g.Save();
                g.SetClip(new System.Drawing.Rectangle(lx, ly, wl, Cell));
                g.TranslateTransform(lx + ox, ly + baseline - ascent);
                g.ScaleTransform(sxL, 1f);
                if (cp != 32) g.DrawString(s, font, white, 0, 0, fmt);
                g.Restore(stL);
                if (Frames) g.DrawRectangle(System.Drawing.Pens.Gray, lx, ly, wl - 1, Cell - 1);
                sbx.Append("\t\t<char id=\"" + cp + "\" x=\"" + lx + "\" x2=\"" + lx + "\" y=\"" + ly + "\" y2=\"" + ly + "\" width=\"" + wl + "\" height=\"" + Cell + "\" xoffset=\"0\" yoffset=\"0\" xadvance=\"" + wl + "\" page=\"0\" chnl=\"15\"/>\n");
                continue;
            }
            if (west.TryGetValue(cp, out fw)) {
                // In game: quad width comes from Futura's box, but quad height/top come from our rectangle
                // (top-aligned to the line). So use a full-height cell and put the glyph on our baseline.
                // The game also widens very narrow glyphs (I . · : …), so give them a minimum-width cell
                // and centre the unstretched glyph inside it.
                // In-game tests show every Latin glyph gets the same slot width (monospaced), whatever
                // its real width: narrow ones were stretched, M/W squeezed. So every Latin cell is
                // MonoWestern px wide, with the glyph at its natural size centred in it (wide glyphs
                // are narrowed just enough to fit).
                int ww = MonoWestern > 0 ? MonoWestern : Cell, wh = Cell;
                // Method C (2026-12-05): the patched ali213.dll sizes ASCII 0x20-0x7E glyphs by our
                // rectangle's width/height ratio, so those get proportional cells = Futura's own advance,
                // with the glyph at its natural size on the pen position (like the English game).
                bool prop = PropWestern && cp >= 0x20 && cp <= 0x7E;
                float shift = 0f;
                if (prop) {
                    ww = Math.Max(1, (int)Math.Round(fw[4] * r));
                    // Futura strokes may reach past the advance (A V W Y v w x y L K f 7 ...) or left of
                    // the pen (J w). Widen the cell so nothing is clipped (the dll then spaces by the cell width).
                    int[] span = InkSpan(fw);
                    if (span != null) {
                        float l = Math.Min(0, fw[3] + span[0]) * r, rr = (fw[3] + span[1]) * r;
                        shift = -l;
                        ww = Math.Max(ww, (int)Math.Ceiling(rr + shift));
                    }
                }
                // Box has ~8 units of empty SDF margin per side; keep the ink at least WesternGap px
                // narrower than the slot so wide letters (M W O N) don't touch their neighbours.
                float gwf = fw[0] * r, ink = (fw[0] - 16) * r, maxInk = ww - WesternGap;
                if (prop) { }
                else if (ink > maxInk) gwf *= maxInk / ink;
                // Slots are equal width, so narrow letters look loosely spaced: widen them a little toward the slot (not 1, I or punctuation).
                else if (WesternWiden > 0 && char.IsLetterOrDigit((char)cp) && cp != '1' && ink >= 8f) gwf *= (ink + (maxInk - ink) * WesternWiden) / ink;
                float padX = prop ? fw[3] * r + shift : (ww - gwf) / 2f;
                if (penX + ww > TexW) { penX = 0; row++; }
                if (row >= rows) throw new Exception("需要的字數 " + set.Count + " 超過字型貼圖容量，請減少罕用字或把字型調小");
                int wx = penX, wy = row * Cell; penX += ww + 2;
                if (cp == 0x2014 || cp == 0x2026) {
                    // Chinese text uses ——/…… : draw them with the CJK font (centred dots, and a dash
                    // stretched slightly past the slot so two in a row join into one line).
                    var st = g.Save();
                    g.SetClip(new System.Drawing.Rectangle(wx, wy, ww, wh));
                    float adv2 = Math.Max(1f, g.MeasureString(s, font, System.Drawing.PointF.Empty, fmt).Width);
                    float sx2 = cp == 0x2014 ? (ww + 4f) / adv2 : Math.Min(1f, ww / adv2);
                    g.TranslateTransform(wx + (ww - adv2 * sx2) / 2f, wy + baseline - ascent);
                    g.ScaleTransform(sx2, 1f);
                    g.DrawString(s, font, white, 0, 0, fmt);
                    g.Restore(st);
                } else if (cp != 32 && westImg != null) {
                    var st = g.Save();
                    g.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.HighQualityBilinear;
                    g.PixelOffsetMode = System.Drawing.Drawing2D.PixelOffsetMode.Half;
                    g.SetClip(new System.Drawing.Rectangle(wx, wy, ww, wh));
                    g.DrawImage(westImg, new System.Drawing.RectangleF(wx + padX, wy + baseline - fw[2] * r, gwf, fw[1] * r), new System.Drawing.RectangleF(fw[5], fw[6], fw[0], fw[1]), System.Drawing.GraphicsUnit.Pixel);
                    g.Restore(st);
                    sdfRects.Add(new System.Drawing.Rectangle(wx, wy, ww, wh));
                } else if (cp != 32) {
                    var st = g.Save();
                    g.SetClip(new System.Drawing.Rectangle(wx, wy, ww, wh));
                    // Futura box: its top edge is fw[2] units above the baseline, its left edge fw[3] units right of the pen.
                    g.TranslateTransform(wx - fw[3] * r, wy + fw[2] * r - ascent);
                    g.DrawString(s, font, white, 0, 0, fmt);
                    g.Restore(st);
                }
                if (Frames) g.DrawRectangle(System.Drawing.Pens.Gray, wx, wy, ww - 1, wh - 1);
                sbx.Append("\t\t<char id=\"" + cp + "\" x=\"" + wx + "\" x2=\"" + wx + "\" y=\"" + wy + "\" y2=\"" + wy + "\" width=\"" + ww + "\" height=\"" + wh + "\" xoffset=\"0\" yoffset=\"0\" xadvance=\"" + ww + "\" page=\"0\" chnl=\"15\"/>\n");
                continue;
            }
            float adv = g.MeasureString(s, font, System.Drawing.PointF.Empty, fmt).Width;
            int w = Math.Max(1, Math.Min(Cell, (int)Math.Round(adv)));
            if (penX + w > TexW) { penX = 0; row++; }
            if (row >= rows) throw new Exception("需要的字數 " + set.Count + " 超過字型貼圖容量，請減少罕用字或把字型調小");
            int gx = penX, cx = penX, cy = row * Cell; penX += w + 2;
            var state = g.Save();
            g.SetClip(new System.Drawing.Rectangle(gx, cy, w, Cell));
            float sx = adv > w && adv > 0 ? w / adv : 1f;
            g.TranslateTransform(gx + (w - adv * sx) / 2f, cy + baseline - ascent);
            g.ScaleTransform(sx, 1f);
            if (cp != 32) g.DrawString(s, font, white, 0, 0, fmt);
            g.Restore(state);
            if (Frames) g.DrawRectangle(System.Drawing.Pens.Gray, gx, cy, w - 1, Cell - 1);
            sbx.Append("\t\t<char id=\"" + cp + "\" x=\"" + gx + "\" x2=\"" + cx + "\" y=\"" + cy + "\" y2=\"" + cy + "\" width=\"" + w + "\" height=\"" + Cell + "\" xoffset=\"0\" yoffset=\"0\" xadvance=\"" + w + "\" page=\"0\" chnl=\"15\"/>\n");
        }
        sbx.Append("\t</chars>\n</font>\n");
        g.Dispose();

        // DDS: 8-bit alpha-only, same header layout as original ali213.d02
        byte[] dds = new byte[128 + TexW * TexH];
        Action<int, uint> W = (o, v) => BitConverter.GetBytes(v).CopyTo(dds, o);
        W(0, 0x20534444); W(4, 0x7C); W(8, 0x1007); W(12, TexH); W(16, TexW);
        W(0x4C, 0x20); W(0x50, 0x2); W(0x58, 8); W(0x68, 0xFF); W(0x6C, 0x1002);
        var bd = bmp.LockBits(new System.Drawing.Rectangle(0, 0, TexW, TexH), System.Drawing.Imaging.ImageLockMode.ReadOnly, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
        byte[] px32 = new byte[bd.Stride * TexH];
        System.Runtime.InteropServices.Marshal.Copy(bd.Scan0, px32, 0, px32.Length);
        bmp.UnlockBits(bd);
        // Futura images are distance fields (edge at 128); the game's shader would fatten them, so turn
        // them into ordinary anti-aliased coverage like the Chinese glyphs (about 1px soft edge).
        foreach (var rc in sdfRects) for (int y = rc.Top; y < rc.Bottom; y++) for (int x = rc.Left; x < rc.Right; x++) {
            int o = y * bd.Stride + x * 4; int v = px32[o];
            int c = Math.Max(0, Math.Min(255, 128 + (v - WesternEdge) * 8));
            px32[o] = px32[o + 1] = px32[o + 2] = (byte)c;
        }
        if (sdfRects.Count > 0) { var bw = bmp.LockBits(new System.Drawing.Rectangle(0, 0, TexW, TexH), System.Drawing.Imaging.ImageLockMode.WriteOnly, System.Drawing.Imaging.PixelFormat.Format32bppArgb); System.Runtime.InteropServices.Marshal.Copy(px32, 0, bw.Scan0, px32.Length); bmp.UnlockBits(bw); }
        for (int y = 0; y < TexH; y++) for (int x = 0; x < TexW; x++) {
            int o = y * bd.Stride + x * 4; int v = Math.Max(px32[o], Math.Max(px32[o + 1], px32[o + 2]));
            dds[128 + y * TexW + x] = (byte)v;
        }
        File.WriteAllBytes(outDds, dds);
        if (PreviewPath != null) bmp.Save(PreviewPath, System.Drawing.Imaging.ImageFormat.Png);
        File.WriteAllBytes(outFntPacked, Container.Pack(new System.Text.UTF8Encoding(false).GetBytes(sbx.ToString())));
        Log.W("字型：" + fam.Name + " " + px + "px，共 " + set.Count + " 字（貼圖使用 " + (row + 1) + "/" + rows + " 行）");
    }
}

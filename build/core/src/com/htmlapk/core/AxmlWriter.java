package com.htmlapk.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Writes a binary AndroidManifest.xml (AXML) from scratch, pure Java.
 *
 * Replicates the template manifest's exact structure, changing only the
 * package name, the application label (as a literal string, not a
 * @string reference), and the activity name (fully qualified).
 *
 * NOTE on the string pool: the task brief said to write a UTF-8 pool "as
 * aapt2 does", but the template manifest itself uses a UTF-16 pool
 * (string-pool flags == 0x00000000, strings stored as u16 length +
 * UTF-16LE chars + u16 NUL). This writer replicates the template's
 * proven UTF-16 layout byte-for-byte in structure, so the chunk layout
 * diffs cleanly against the template. A UTF-8 pool would also be valid
 * AXML, but matching the template is the safer, evidence-backed choice.
 *
 * Chunk types: RES_XML_TYPE=0x0003, STRING_POOL=0x0001,
 * RESOURCE_MAP=0x0180, START_NAMESPACE=0x0100, END_NAMESPACE=0x0101,
 * START_ELEMENT=0x0102, END_ELEMENT=0x0103.
 * Attribute value types: STRING=0x03, REFERENCE=0x01, INT_DEC=0x10,
 * INT_HEX=0x11, INT_BOOLEAN=0x12.
 */
public final class AxmlWriter {

    public static final String ANDROID_NS = "http://schemas.android.com/apk/res/android";
    public static final String ACTIVITY_FQCN = "com.htmlapk.template.MainActivity";

    private static final int TYPE_STRING = 0x03;
    private static final int TYPE_REFERENCE = 0x01;
    private static final int TYPE_INT_DEC = 0x10;
    private static final int TYPE_INT_HEX = 0x11;
    private static final int TYPE_INT_BOOLEAN = 0x12;

    private AxmlWriter() {}

    /** One attribute of one element. */
    private static final class Attr {
        final String ns;      // null = no namespace
        final String name;
        final String stringValue; // for TYPE_STRING, also the raw value
        final int type;
        final int data;
        Attr(String ns, String name, String stringValue, int type, int data) {
            this.ns = ns; this.name = name; this.stringValue = stringValue;
            this.type = type; this.data = data;
        }
    }

    /** One element (start + end), with children. */
    private static final class Elem {
        final String name;
        final int line;
        final List<Attr> attrs = new ArrayList<>();
        final List<Elem> children = new ArrayList<>();
        Elem(String name, int line) { this.name = name; this.line = line; }
        Elem attr(String ns, String name, String stringValue, int type, int data) {
            attrs.add(new Attr(ns, name, stringValue, type, data));
            return this;
        }
        Elem child(Elem e) { children.add(e); return this; }
    }

    private static Attr s(String name, String value) {
        return new Attr(ANDROID_NS, name, value, TYPE_STRING, -1); // data filled later
    }
    private static Attr sNoNs(String name, String value) {
        return new Attr(null, name, value, TYPE_STRING, -1);
    }
    private static Attr i(String name, int value) {
        return new Attr(ANDROID_NS, name, null, TYPE_INT_DEC, value);
    }
    private static Attr iNoNs(String name, int value) {
        return new Attr(null, name, null, TYPE_INT_DEC, value);
    }

    /**
     * Builds the binary manifest for the given package and app label.
     * versionCode is always 2, versionName always "1.1".
     */
    public static byte[] build(String packageName, String appLabel) throws IOException {
        if (packageName == null || packageName.isEmpty()) throw new IllegalArgumentException("packageName");
        if (appLabel == null || appLabel.isEmpty()) throw new IllegalArgumentException("appLabel");

        // ---- element tree (line numbers copied from the template) ----
        Elem manifest = new Elem("manifest", 2)
                .attr(ANDROID_NS, "versionCode", null, TYPE_INT_DEC, 2)
                .attr(ANDROID_NS, "versionName", "1.1", TYPE_STRING, -1)
                .attr(ANDROID_NS, "compileSdkVersion", null, TYPE_INT_DEC, 34)
                .attr(ANDROID_NS, "compileSdkVersionCodename", "14", TYPE_STRING, -1)
                .attr(null, "package", packageName, TYPE_STRING, -1)
                .attr(null, "platformBuildVersionCode", null, TYPE_INT_DEC, 34)
                .attr(null, "platformBuildVersionName", "14", TYPE_STRING, -1);
        manifest.child(new Elem("uses-sdk", 0)
                .attr(ANDROID_NS, "minSdkVersion", null, TYPE_INT_DEC, 21)
                .attr(ANDROID_NS, "targetSdkVersion", null, TYPE_INT_DEC, 34));
        manifest.child(new Elem("uses-permission", 5)
                .attr(ANDROID_NS, "name", "android.permission.INTERNET", TYPE_STRING, -1));
        Elem app = new Elem("application", 7)
                .attr(ANDROID_NS, "theme", null, TYPE_REFERENCE, 0x01030241)
                .attr(ANDROID_NS, "label", appLabel, TYPE_STRING, -1)
                .attr(ANDROID_NS, "icon", null, TYPE_REFERENCE, 0x7f030000)
                .attr(ANDROID_NS, "allowBackup", null, TYPE_INT_BOOLEAN, -1) // true = 0xffffffff
                .attr(ANDROID_NS, "usesCleartextTraffic", null, TYPE_INT_BOOLEAN, -1);
        Elem activity = new Elem("activity", 13)
                .attr(ANDROID_NS, "name", ACTIVITY_FQCN, TYPE_STRING, -1)
                .attr(ANDROID_NS, "exported", null, TYPE_INT_BOOLEAN, -1)
                .attr(ANDROID_NS, "configChanges", null, TYPE_INT_HEX, 0x000004a0);
        Elem filter = new Elem("intent-filter", 17);
        filter.child(new Elem("action", 18)
                .attr(ANDROID_NS, "name", "android.intent.action.MAIN", TYPE_STRING, -1));
        filter.child(new Elem("category", 19)
                .attr(ANDROID_NS, "name", "android.intent.category.LAUNCHER", TYPE_STRING, -1));
        activity.child(filter);
        app.child(activity);
        manifest.child(app);

        // ---- string pool, in the template's exact order ----
        // Indices 0..13 are the android attribute names (also the resource-map order).
        // 14..16 are values, 17..33 are element names / values / the android URI,
        // 34 is the new app-label literal appended at the end.
        List<String> pool = new ArrayList<>();
        String[] fixed = {
            "theme", "label", "icon", "name", "exported", "configChanges",
            "minSdkVersion", "versionCode", "versionName", "targetSdkVersion",
            "allowBackup", "usesCleartextTraffic", "compileSdkVersion",
            "compileSdkVersionCodename",
            ACTIVITY_FQCN, "1.1", "14",
            "action", "activity", "android",
            "android.intent.action.MAIN", "android.intent.category.LAUNCHER",
            "android.permission.INTERNET", "application", "category",
            packageName, ANDROID_NS, "intent-filter", "manifest", "package",
            "platformBuildVersionCode", "platformBuildVersionName",
            "uses-permission", "uses-sdk"
        };
        for (String s : fixed) pool.add(s);
        pool.add(appLabel); // index 34
        Map<String, Integer> index = new LinkedHashMap<>();
        for (int i = 0; i < pool.size(); i++) index.put(pool.get(i), i);

        // Resource IDs for the android-namespaced attribute names, in pool order.
        int[] resIds = {
            0x01010000, // theme
            0x01010001, // label
            0x01010002, // icon
            0x01010003, // name
            0x01010010, // exported
            0x0101001f, // configChanges
            0x0101020c, // minSdkVersion
            0x0101021b, // versionCode
            0x0101021c, // versionName
            0x01010270, // targetSdkVersion
            0x01010280, // allowBackup
            0x010104ec, // usesCleartextTraffic
            0x01010572, // compileSdkVersion
            0x01010573, // compileSdkVersionCodename
        };

        LE out = new LE();
        // File header placeholder; total size patched at the end.
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        LE b = new LE(body);
        writeStringPool(b, pool);
        writeResourceMap(b, resIds);
        int androidIdx = index.get("android");
        int uriIdx = index.get(ANDROID_NS);
        // START_NAMESPACE (line 2)
        b.u16(0x0100); b.u16(16); b.u32(24);
        b.u32(2); b.u32(-1); b.u32(androidIdx); b.u32(uriIdx);
        writeElement(b, manifest, index);
        // END_NAMESPACE (line 2)
        b.u16(0x0101); b.u16(16); b.u32(24);
        b.u32(2); b.u32(-1); b.u32(androidIdx); b.u32(uriIdx);
        byte[] bodyBytes = body.toByteArray();

        out.u16(0x0003); out.u16(8); out.u32(8 + bodyBytes.length);
        out.write(bodyBytes);
        return out.toByteArray();
    }

    private static void writeStringPool(LE b, List<String> pool) throws IOException {
        // Build string data first so offsets are known.
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        LE d = new LE(data);
        int[] offsets = new int[pool.size()];
        for (int i = 0; i < pool.size(); i++) {
            offsets[i] = data.size();
            String s = pool.get(i);
            d.u16(s.length());
            d.write(s.getBytes(StandardCharsets.UTF_16LE));
            d.u16(0);
        }
        byte[] dataBytes = data.toByteArray();
        int stringsStart = 28 + pool.size() * 4;
        int size = stringsStart + dataBytes.length;
        size = (size + 3) & ~3; // 4-byte align the chunk
        b.u16(0x0001); b.u16(28); b.u32(size);
        b.u32(pool.size()); b.u32(0); b.u32(0); // count, styles, flags=0 (UTF-16)
        b.u32(stringsStart); b.u32(0);          // stringsStart, stylesStart
        for (int o : offsets) b.u32(o);
        b.write(dataBytes);
        // Pad the chunk to a 4-byte boundary.
        int written = 28 + pool.size() * 4 + dataBytes.length;
        int pad = (4 - (written % 4)) % 4;
        for (int i = 0; i < pad; i++) b.u8(0);
    }

    private static void writeResourceMap(LE b, int[] resIds) {
        b.u16(0x0180); b.u16(8); b.u32(8 + resIds.length * 4);
        for (int id : resIds) b.u32(id);
    }

    private static void writeElement(LE b, Elem e, Map<String, Integer> index) throws IOException {
        int nameIdx = index.get(e.name);
        int size = 16 + 20 + e.attrs.size() * 20;
        b.u16(0x0102); b.u16(16); b.u32(size);
        b.u32(e.line); b.u32(-1); b.u32(-1); b.u32(nameIdx);
        b.u16(20); b.u16(20); b.u16(e.attrs.size());
        b.u16(0); b.u16(0); b.u16(0); // idIndex, classIndex, styleIndex (0, as template)
        for (Attr a : e.attrs) {
            int nsIdx = a.ns == null ? -1 : index.get(a.ns);
            int nameIdx2 = index.get(a.name);
            int rawIdx = -1;
            int dataVal = a.data;
            if (a.type == TYPE_STRING) {
                rawIdx = index.get(a.stringValue);
                dataVal = rawIdx;
            }
            b.u32(nsIdx); b.u32(nameIdx2); b.u32(rawIdx);
            b.u16(8); b.u8(0); b.u8(a.type); b.u32(dataVal);
        }
        for (Elem c : e.children) writeElement(b, c, index);
        // END_ELEMENT
        b.u16(0x0103); b.u16(16); b.u32(24);
        b.u32(e.line); b.u32(-1); b.u32(-1); b.u32(nameIdx);
    }

    /** Little-endian writer over a ByteArrayOutputStream. */
    static final class LE {
        private final ByteArrayOutputStream out;
        LE() { this(new ByteArrayOutputStream()); }
        LE(ByteArrayOutputStream out) { this.out = out; }
        void u8(int v) { out.write(v & 0xFF); }
        void u16(int v) { out.write(v & 0xFF); out.write((v >>> 8) & 0xFF); }
        void u32(int v) {
            out.write(v & 0xFF); out.write((v >>> 8) & 0xFF);
            out.write((v >>> 16) & 0xFF); out.write((v >>> 24) & 0xFF);
        }
        void u32(long v) { u32((int) v); }
        void write(byte[] bs) throws IOException { out.write(bs); }
        int size() { return out.size(); }
        byte[] toByteArray() { return out.toByteArray(); }
    }
}

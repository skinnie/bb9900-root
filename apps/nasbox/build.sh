#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DISK="/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c"
JDK="$DISK/dev-toolchain/jdk8u504-b01/bin"
SDK="$DISK/gmaps-bb/mgmaps142/sdk/bb5"
API="$SDK/lib/net_rim_api.jar"
PG="$DISK/dev-toolchain/proguard/proguard-base-6.2.2.jar"
BC="$DISK/bbotp/third_party/bc-j2me-1.70"

rm -rf "$HERE/build" "$HERE/out" && mkdir -p "$HERE/build" "$HERE/out"

echo "Compiling..."
"$JDK/javac" -nowarn -encoding UTF-8 -source 1.3 -target 1.3 \
    -bootclasspath "$API" \
    -sourcepath "$BC/src:$BC/java-stubs" \
    -d "$HERE/build" \
    "$HERE/src/NasBox.java" "$HERE/src/MiniTls.java" "$HERE/src/MiniTls13.java" 2>&1

echo "Relocating java.* stubs to stub.*..."
STUBS=()
while IFS= read -r -d '' f; do
    rel="${f#$HERE/build/}"
    name="${rel%.class}"
    STUBS+=("$name")
done < <(find "$HERE/build/java" -name '*.class' -print0 2>/dev/null)

if [ ${#STUBS[@]} -gt 0 ]; then
    echo "  ${#STUBS[@]} stub class(es)"
    for name in "${STUBS[@]}"; do
        dst="$HERE/build/stub/${name#java/}.class"
        mkdir -p "$(dirname "$dst")"
        mv "$HERE/build/$name.class" "$dst"
    done
    rmdir -p "$HERE/build/java" 2>/dev/null || true

    while IFS= read -r -d '' cf; do
        for name in "${STUBS[@]}"; do
            newname="stub/${name#java/}"
            LC_ALL=C sed -i "s|$name|$newname|g" "$cf"
        done
    done < <(find "$HERE/build" -name '*.class' -print0)
    echo "  Done"
fi

echo "ProGuard..."
"$JDK/java" -jar "$PG" \
    -injars "$HERE/build" \
    -outjars "$HERE/out/nasbox.jar" \
    -libraryjars "$API" \
    -microedition -dontobfuscate -dontoptimize -dontnote \
    -keep 'public class NasBox { public static void main(java.lang.String[]); }' \
    -dontwarn >/dev/null

if unzip -l out/nasbox.jar | grep -qE ' (java|javax)/'; then
    echo "FATAL: java.*/javax.* classes in jar" >&2
    unzip -l out/nasbox.jar | grep -E ' (java|javax)/' >&2
    exit 1
fi
echo "OK: no restricted package classes"

STUB="$HERE/out/.stub"; mkdir -p "$STUB"
cat > "$STUB/preverify" <<'EOS'
#!/usr/bin/env bash
out=""; inputs=()
while [ $# -gt 0 ]; do case "$1" in -d) out="$2"; shift 2;; -classpath|-cp) shift 2;; -*) shift;; @*) while read -r l; do inputs+=("$l"); done < "${1#@}"; shift;; *) inputs+=("$1"); shift;; esac; done
mkdir -p "$out"
for i in "${inputs[@]}"; do if [ -d "$i" ]; then cp -r "$i"/. "$out"/; elif [[ "$i" == *.jar || "$i" == *.zip ]]; then (cd "$out" && unzip -qo "$i"); else cp "$i" "$out"/; fi; done
EOS
chmod +x "$STUB/preverify"; cp "$STUB/preverify" "$SDK/bin/preverify"; export PATH="$STUB:$PATH"

cd "$HERE/out"
cp "$DISK/bbotp/bb/res/icon.png" .
cat > nasbox.rapc <<EOR
MIDlet-Name: nasbox
MIDlet-Version: 2.0.0
MIDlet-Vendor: NasBox
MIDlet-Description: NAS browser + audio + sync over TLS 1.3
MIDlet-Jar-URL: nasbox.jar
MIDlet-Jar-Size: $(stat -c %s nasbox.jar)
MicroEdition-Profile: MIDP-2.0
MicroEdition-Configuration: CLDC-1.1
MIDlet-1: NasBox,icon.png,NasBox
RIM-MIDlet-Flags-1: 0
MIDlet-2: NasBox Sync,,NasBox
RIM-MIDlet-Flags-2: 1
RIM-MIDlet-Position-2: 0
EOR

echo "RAPC..."
"$JDK/java" -jar "$SDK/bin/rapc.jar" \
    import="$API" codename=nasbox nasbox.rapc nasbox.jar 2>&1 | tail -5

echo "Built: $(ls -la nasbox.cod 2>/dev/null || echo 'FAILED')"

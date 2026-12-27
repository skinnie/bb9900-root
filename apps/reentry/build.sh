#!/usr/bin/env bash
# Build the on-device /reentry server COD (BB 9900 / OS 7.1.0.342).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DISK="/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c"
JDK="$DISK/dev-toolchain/jdk8u504-b01/bin"
SDK="$DISK/gmaps-bb/mgmaps142/sdk/bb5"
API="$SDK/lib/net_rim_api.jar"
PG="$DISK/dev-toolchain/proguard/proguard-base-6.2.2.jar"
ROOT="$(cd "$HERE/../.." && pwd)"

rm -rf "$HERE/build" "$HERE/out" && mkdir -p "$HERE/build/gen" "$HERE/out"
python3 "$HERE/gen_verify.py" "$HERE/build/stage_verify.js"
python3 "$HERE/gen_templates.py" "$HERE/build/gen" "$HERE/build/stage_verify.js"

echo "[1/4] javac..."
"$JDK/javac" -nowarn -encoding UTF-8 -source 1.3 -target 1.3 \
    -bootclasspath "$API" \
    -d "$HERE/build" \
    "$HERE/src/ReentryApp.java" "$HERE/build/gen/"*.java 2>&1 | grep -v "bootstrap class path\|source value 1.3\|target value 1.3\|deprecat" || true
if [ ! -f "$HERE/build/ReentryApp.class" ] || [ ! -f "$HERE/build/Templates.class" ]; then echo "javac FAILED" >&2; exit 1; fi

echo "[2/4] ProGuard..."
"$JDK/java" -jar "$PG" \
    -injars "$HERE/build" \
    -outjars "$HERE/out/reentry.jar" \
    -libraryjars "$API" \
    -microedition -dontobfuscate -dontoptimize -dontshrink -dontwarn -dontnote \
    -keep 'public class ReentryApp { public static void main(java.lang.String[]); }' \
    -keep 'public class Templates' -keep 'public class Tpl*' >/dev/null

if unzip -l "$HERE/out/reentry.jar" | grep -qE ' (java|javax)/'; then
    echo "FATAL: java.*/javax.* classes remain in jar" >&2; exit 1
fi

STUB="$HERE/out/.stub"; mkdir -p "$STUB"
cat > "$STUB/preverify" <<'EOS'
#!/usr/bin/env bash
out=""; inputs=()
while [ $# -gt 0 ]; do case "$1" in -d) out="$2"; shift 2;; -classpath|-cp) shift 2;; -*) shift;; @*) while read -r l; do inputs+=("$l"); done < "${1#@}"; shift;; *) inputs+=("$1"); shift;; esac; done
mkdir -p "$out"
for i in "${inputs[@]}"; do if [ -d "$i" ]; then cp -r "$i"/. "$out"/; elif [[ "$i" == *.jar || "$i" == *.zip ]]; then (cd "$out" && unzip -qo "$i"); else cp "$i" "$out"/; fi; done
EOS
chmod +x "$STUB/preverify"; cp "$STUB/preverify" "$SDK/bin/preverify"; export PATH="$STUB:$PATH"

echo "[3/4] rapc..."
cd "$HERE/out"
cp "$DISK/bbotp/bb/res/icon.png" .
cat > reentry.rapc <<EOR
MIDlet-Name: Reentry
MIDlet-Version: 1.0.4
MIDlet-Vendor: ReentryKit
MIDlet-Description: On-device /reentry server (BB 9900 342 TLS 1.2 M1+M2 V12)
MIDlet-Jar-URL: reentry.jar
MIDlet-Jar-Size: $(stat -c %s reentry.jar)
MicroEdition-Profile: MIDP-2.0
MicroEdition-Configuration: CLDC-1.1
MIDlet-1: Reentry,icon.png,ReentryApp
RIM-MIDlet-Flags-1: 0
EOR
"$JDK/java" -jar "$SDK/bin/rapc.jar" \
    import="$API" codename=reentry reentry.rapc reentry.jar 2>&1 | tail -8

echo "[4/4] built:"
ls -la "$HERE/out/reentry.cod" "$HERE/out/reentry.jar" 2>/dev/null || { echo "FAILED"; exit 1; }

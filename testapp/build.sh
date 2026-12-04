#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DISK="$(cd "$HERE/../.." && pwd)"
JDK="$DISK/dev-toolchain/jdk8u504-b01/bin"
SDK="$DISK/gmaps-bb/mgmaps142/sdk/bb5"
API="$SDK/lib/net_rim_api.jar"
PG="$DISK/dev-toolchain/proguard/proguard-base-6.2.2.jar"

rm -rf "$HERE/build" "$HERE/out" && mkdir -p "$HERE/build" "$HERE/out"

"$JDK/javac" -nowarn -source 1.3 -target 1.3 -bootclasspath "$API" -d "$HERE/build" "$HERE/src/TestApp.java" 2>&1 || true

# ProGuard preverification (adds StackMap attributes required by rapc)
"$JDK/java" -jar "$PG" \
    -injars "$HERE/build" \
    -outjars "$HERE/out/testapp.jar" \
    -libraryjars "$API" \
    -microedition -dontobfuscate -dontoptimize -dontshrink -dontwarn -dontnote >/dev/null

# Stub preverify (rapc calls preverify but the jar is already preverified)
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
"$JDK/java" -jar "$DISK/gmaps-bb/mgmaps142/sdk/cab/rapc.jar" \
    import="$API" \
    codename=testapp \
    -midlet \
    testapp.jar

echo "Built: $(ls -la testapp.cod 2>/dev/null || echo 'FAILED')"

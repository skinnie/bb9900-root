#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DISK="$(cd "$HERE/../.." && pwd)"
JDK="$DISK/dev-toolchain/jdk8u504-b01/bin"
SDK="$DISK/gmaps-bb/mgmaps142/sdk/bb5"
API="$SDK/lib/net_rim_api.jar"
PG="$DISK/dev-toolchain/proguard/proguard-base-6.2.2.jar"

cd "$HERE"
rm -rf build out && mkdir -p build out

# Compile — source 1.3 for BB JVM, only bootclasspath is the BB API
"$JDK/javac" -nowarn -source 1.3 -target 1.3 -bootclasspath "$API" -d build src/ReflectTest.java 2>&1

# Preverify via ProGuard (BB JVM needs preverified bytecode)
"$JDK/java" -jar "$PG" \
  -injars build \
  -outjars out/reflecttest.jar \
  -libraryjars "$API" \
  -dontoptimize -dontshrink -dontobfuscate \
  -microedition \
  -keep 'public class ReflectTest { *; }' \
  >/dev/null 2>&1

# rapc stub (same as bbnav)
STUB="$HERE/out/.stub"; mkdir -p "$STUB"
cat > "$STUB/preverify" <<'EOS'
#!/usr/bin/env bash
out=""; inputs=()
while [ $# -gt 0 ]; do case "$1" in -d) out="$2"; shift 2;; -classpath|-cp) shift 2;; -*) shift;; @*) while read -r l; do inputs+=("$l"); done < "${1#@}"; shift;; *) inputs+=("$1"); shift;; esac; done
mkdir -p "$out"
for i in "${inputs[@]}"; do if [ -d "$i" ]; then cp -r "$i"/. "$out"/; elif [[ "$i" == *.jar || "$i" == *.zip ]]; then (cd "$out" && unzip -qo "$i"); else cp "$i" "$out"/; fi; done
EOS
chmod +x "$STUB/preverify"
cp "$STUB/preverify" "$SDK/bin/preverify"
export PATH="$STUB:$PATH"

# rapc to .cod
cd out
cat > reflecttest.rapc <<EOR
MIDlet-Name: reflecttest
MIDlet-Version: 0.0.1
MIDlet-Vendor: test
MIDlet-Description: Reflection API test
MIDlet-Jar-URL: reflecttest.jar
MIDlet-Jar-Size: $(stat -c %s reflecttest.jar)
MicroEdition-Profile: MIDP-2.0
MicroEdition-Configuration: CLDC-1.1
MIDlet-1: reflecttest,,ReflectTest
RIM-MIDlet-Flags-1: 0
EOR

"$JDK/java" -jar "$SDK/bin/rapc.jar" import="$API" codename=reflecttest reflecttest.rapc reflecttest.jar

if [ -f reflecttest.cod ]; then
    echo "SUCCESS: reflecttest.cod ($(stat -c %s reflecttest.cod) bytes)"
    # Show signatures
    cd "$HERE/.."
    python3 -I bb9900_root.py cod-info "$HERE/out/reflecttest.cod" 2>/dev/null || true
else
    echo "FAILED: rapc did not produce reflecttest.cod"
    exit 1
fi

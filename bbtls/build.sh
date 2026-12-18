#!/usr/bin/env bash
# Build bbtls test COD for BlackBerry OS 7.1 (9900)
# Adapted from bbotp/build-bb.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DISK="$(cd "$HERE/../.." && pwd)"
JDK="$DISK/dev-toolchain/jdk8u504-b01/bin"
SDK="$DISK/gmaps-bb/mgmaps142/sdk/bb5"
API="$SDK/lib/net_rim_api.jar"
PG="$DISK/dev-toolchain/proguard/proguard-base-6.2.2.jar"
OS7CLS="$DISK/bbsim/os-jars/net_rim_cldc.jar"
OS7COD="$DISK/bbsim/x/Java"
VERSION=0.0.1
BC="$DISK/bbotp/third_party/bc-j2me-1.70"

cd "$HERE"
rm -rf build out && mkdir -p build out

# Compile: same approach as bbotp — compile only our source, let -sourcepath resolve BC on demand
"$JDK/javac" -nowarn -encoding UTF-8 -source 1.3 -target 1.3 \
    -bootclasspath "$OS7CLS:$API" \
    -sourcepath "$BC/src:$BC/java-stubs" \
    -d build \
    $(find src -name '*.java')

# ProGuard preverify + shrink + obfuscate (java-stubs like BigInteger get renamed out of java.*)
cat > build/proguard.pro <<'PRO'
-dontwarn
-dontoptimize
-microedition
-repackageclasses 'bc'
-keep public class bbtls.TlsTest { public static void main(java.lang.String[]); }
-keep class bbtls.Tls12 { *; }
-keep class bbtls.TlsBrowser { *; }
-keep class bbtls.Der { *; }
PRO
"$JDK/java" -jar "$PG" -injars build -outjars out/bbtls.jar -libraryjars "$OS7CLS:$API" @build/proguard.pro
if unzip -l out/bbtls.jar | grep -q ' java/'; then echo "WARNING: java.* classes in jar (ProGuard should have renamed them):" >&2; unzip -l out/bbtls.jar | grep ' java/' >&2; fi

# rapc preverify stub (same as bbotp)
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

# Build OS7 API jar (same as bbotp)
O7="$HERE/build/os7"; rm -rf "$O7"; mkdir -p "$O7/api" "$O7/cods"
for m in net_rim_cldc net_rim_os; do
  if unzip -tq "$OS7COD/$m.cod" >/dev/null 2>&1; then (cd "$O7/cods" && unzip -qo "$OS7COD/$m.cod"); else cp "$OS7COD/$m.cod" "$O7/cods/"; fi
  (cd "$O7/cods" && unzip -qo "$API" "$m.csl" "$m.cso" 2>/dev/null || true)
done
(cd "$O7/cods" && "$JDK/jar" cfM "$O7/api/net_rim_api.jar" .)

# rapc
cd out
cat > bbtls.rapc <<EOR
MIDlet-Name: bbtls
MIDlet-Version: $VERSION
MIDlet-Vendor: bbtls
MIDlet-Description: TLS 1.2 socket test
MIDlet-Jar-URL: bbtls.jar
MIDlet-Jar-Size: $(stat -c %s bbtls.jar)
MicroEdition-Profile: MIDP-2.0
MicroEdition-Configuration: CLDC-1.1
MIDlet-1: bbtls,,
RIM-MIDlet-Flags-1: 0
EOR
"$JDK/java" -jar "$SDK/bin/rapc.jar" import="$O7/api/net_rim_api.jar" codename=bbtls bbtls.rapc bbtls.jar
[ -f bbtls.cod ] || { echo "rapc did not produce bbtls.cod" >&2; exit 1; }
ls -la bbtls.cod
echo "Done: out/bbtls.cod"

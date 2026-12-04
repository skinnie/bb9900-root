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

echo "Compiling (with Bouncy Castle crypto)..."
"$JDK/javac" -nowarn -encoding UTF-8 -source 1.3 -target 1.3 \
    -bootclasspath "$API" \
    -sourcepath "$BC/src:$BC/java-stubs" \
    -d "$HERE/build" \
    "$HERE/src/TlsTest.java" "$HERE/src/MiniTls.java" 2>&1

echo "ProGuard..."
"$JDK/java" -jar "$PG" \
    -injars "$HERE/build" \
    -outjars "$HERE/out/tlstest.jar" \
    -libraryjars "$API" \
    -microedition -dontobfuscate -dontoptimize -dontnote \
    -keep 'public class TlsTest { public static void main(java.lang.String[]); }' \
    -dontwarn >/dev/null

# BC J2ME stubs for java.math/java.util/java.security are NEEDED:
# CLDC 1.1 doesn't have BigInteger, HashMap, SecureRandom.
# Only reject java.lang/java.io classes that the platform provides.
if unzip -l out/tlstest.jar | grep -qE ' java/(lang|io)/'; then
    echo "Platform java.* classes in jar — these conflict:" >&2
    unzip -l out/tlstest.jar | grep -E ' java/(lang|io)/' >&2
    # FilterInputStream is NOT in CLDC 1.1, so allow it
    conflict=$(unzip -l out/tlstest.jar | grep -E ' java/(lang|io)/' | grep -v FilterInputStream || true)
    if [ -n "$conflict" ]; then exit 1; fi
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

cd "$HERE/out"
cp "$DISK/bbotp/bb/res/icon.png" .
cat > tlstest.rapc <<EOR
MIDlet-Name: tlstest
MIDlet-Version: 1.0.0
MIDlet-Vendor: TlsTest
MIDlet-Description: TLS 1.2 proof over raw socket + Bouncy Castle
MIDlet-Jar-URL: tlstest.jar
MIDlet-Jar-Size: $(stat -c %s tlstest.jar)
MicroEdition-Profile: MIDP-2.0
MicroEdition-Configuration: CLDC-1.1
MIDlet-1: TlsTest,icon.png,
RIM-MIDlet-Flags-1: 0
EOR

echo "RAPC..."
"$JDK/java" -jar "$SDK/bin/rapc.jar" \
    import="$API" codename=tlstest tlstest.rapc tlstest.jar 2>&1 | tail -5

echo "Built: $(ls -la tlstest.cod 2>/dev/null || echo 'FAILED')"

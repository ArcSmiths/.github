#!/usr/bin/env bash
set -euo pipefail

[[ "$GODOT_VERSION" =~ ^4\.[0-9]+(\.[0-9]+)?$ ]]
scratch="$(mktemp -d "$RELEASE_WORK/download.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT
base="https://github.com/godotengine/godot-builds/releases/download/$GODOT_VERSION-stable"
host="$(uname -s)"
engine_dir="$RELEASE_WORK/godot-bin"
editor_data="$engine_dir/editor_data"
template_dir="$editor_data/export_templates/$GODOT_VERSION.stable"

case "$host" in
  Linux) binary="Godot_v$GODOT_VERSION-stable_linux.x86_64" ;;
  Darwin) binary="Godot_v$GODOT_VERSION-stable_macos.universal" ;;
  *) exit 1 ;;
esac

engine_asset="$binary.zip"
template_asset="Godot_v$GODOT_VERSION-stable_export_templates.tpz"
cache_base="${GODOT_CACHE_DIR:-$HOME/.cache/arcsmiths-godot}"
cache_dir="$cache_base/$GODOT_VERSION"

verify_asset() {
  local asset="$1"
  local expected
  expected="$(awk -v name="$asset" '$2 == name || $2 == "*" name { print; found = 1 } END { if (!found) exit 1 }' SHA512-SUMS.txt)" || return 1
  [[ -n "$expected" ]] || return 1
  printf '%s\n' "$expected" | shasum -a 512 -c - >/dev/null
}

(
  cd "$scratch"
  # Always fetch upstream checksums fresh; never trust a cached manifest.
  curl --fail --silent --show-error --location --retry 3 "$base/SHA512-SUMS.txt" -o SHA512-SUMS.txt
  cache_hit=false
  if [[ "${GODOT_USE_CACHE:-false}" == "true" && -f "$cache_dir/$engine_asset" && -f "$cache_dir/$template_asset" ]]; then
    cp "$cache_dir/$engine_asset" "$cache_dir/$template_asset" .
    if verify_asset "$engine_asset" && verify_asset "$template_asset"; then
      cache_hit=true
    else
      rm -f -- "$engine_asset" "$template_asset"
    fi
  fi
  if [[ "$cache_hit" != "true" ]]; then
    for asset in "$engine_asset" "$template_asset"; do
      curl --fail --silent --show-error --location --retry 3 "$base/$asset" -o "$asset"
      verify_asset "$asset"
    done
    if [[ "${GODOT_USE_CACHE:-false}" == "true" ]]; then
      mkdir -p "$cache_dir"
      tmp_cache="$(mktemp -d "$cache_dir.tmp.XXXXXX" 2>/dev/null || true)"
      if [[ -n "$tmp_cache" ]]; then
        cp "$engine_asset" "$template_asset" "$tmp_cache/"
        mv "$tmp_cache/$engine_asset" "$cache_dir/$engine_asset"
        mv "$tmp_cache/$template_asset" "$cache_dir/$template_asset"
        rmdir "$tmp_cache"
      fi
    fi
  fi
  unzip -q "$engine_asset"
  unzip -q "$template_asset"
)

mkdir -p "$template_dir"
touch "$engine_dir/_sc_"
cp -R "$scratch/templates/." "$template_dir/"
if [[ "$host" == Darwin ]]; then
  mv "$scratch/Godot.app" "$engine_dir/"
  ln -s "$engine_dir/Godot.app/Contents/MacOS/Godot" "$engine_dir/godot"
else
  mv "$scratch/$binary" "$engine_dir/godot"
  sdk="${ANDROID_SDK_ROOT:-$ANDROID_HOME}"
  minor="$(cut -d. -f1,2 <<< "$GODOT_VERSION")"
  cat > "$editor_data/editor_settings-$minor.tres" <<EOF
[gd_resource type="EditorSettings" format=3]

[resource]
export/android/android_sdk_path = "$sdk"
export/android/java_sdk_path = "$JAVA_HOME"
EOF
  if [[ "$minor" != "4" ]]; then
    cp "$editor_data/editor_settings-$minor.tres" "$editor_data/editor_settings-4.tres"
  fi
  gradle_config="$(unzip -p "$template_dir/android_source.zip" config.gradle)"
  platform="$(awk -F '[ : ,]+' '/^[[:space:]]*compileSdk[[:space:]]*:/ { print $3; exit }' <<< "$gradle_config")"
  build_tools="$(awk -F "'" '/^[[:space:]]*buildTools[[:space:]]*:/ { print $2; exit }' <<< "$gradle_config")"
  [[ "$platform" =~ ^[0-9]+$ && "$build_tools" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
  sdkmanager "platforms;android-$platform" "build-tools;$build_tools"
fi
printf '%s\n' "$engine_dir" >> "$GITHUB_PATH"

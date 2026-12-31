#!/usr/bin/env bash
# check-release.sh <tag>
# Fails unless the tag matches <Version> in Directory.Build.props and is on main, no package has that version on nuget.org yet, and the packages are
# compared with their last release. Prints the version.
set -euo pipefail
cd "$(dirname "$0")/../.."
fail() { echo "::error::$1" >&2; exit 1; }
tag=${1:?Give the tag}
version=$(sed -n 's/.*<Version>\(.*\)<\/Version>.*/\1/p' Directory.Build.props)
baseline=$(sed -n 's/.*<PackageValidationBaselineVersion>\(.*\)<\/PackageValidationBaselineVersion>.*/\1/p' Directory.Build.props)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]] || fail "\"$version\" in Directory.Build.props is not a version, such as 0.1.0 or 0.1.0-preview.1."
[ "$tag" = "v$version" ] || fail "Tag $tag does not match version $version in Directory.Build.props. Change the version in a pull request first."
git merge-base --is-ancestor HEAD refs/remotes/origin/main || fail "Tag $tag is not on main."

# A published version can never change, and the push skips one that is there. So a second release of it would seem to work, and change nothing.
reply=$(mktemp)
trap 'rm -f "$reply"' EXIT
for project in src/*/*.csproj; do
  name=$(basename "$project" .csproj)
  id=$(tr '[:upper:]' '[:lower:]' <<< "$name")
  status=$(curl --silent --show-error --retry 3 --max-time 30 --output "$reply" --write-out '%{http_code}' "https://api.nuget.org/v3-flatcontainer/$id/index.json")
  case $status in
    404) ;; # No version yet.
    200)
      jq -e '.versions | type == "array" and length > 0 and all(type == "string")' "$reply" > /dev/null || fail "nuget.org's answer for $name is not a list of versions."
      ! jq -e --arg version "$version" '.versions | index($version | ascii_downcase)' "$reply" > /dev/null || fail "$name $version is on nuget.org already. If a release stopped halfway, choose \"Re-run failed jobs\" on its run. If not, raise the version."
      # Otherwise a break of something that is new in the last release would go unseen.
      last=$(jq -r '.versions | last' "$reply")
      [ "$last" = "$baseline" ] || fail "The last release of $name is $last, and <PackageValidationBaselineVersion> in Directory.Build.props is \"$baseline\". Do step 4 at the top of release.yml for $last first."
      ! grep -qi '<PackageValidationBaselineVersion' "$project" || fail "$name has a release now, $last. Take <PackageValidationBaselineVersion> out of $project, so that it is compared with it."
      ;;
    *) fail "nuget.org answered $status for $name." ;;
  esac
done
echo "$version"

#!/bin/sh
# Publishes main to GitHub with the documentation in English: the files listed in i18n/en/SOURCES are
# replaced by their translations from i18n/en/, and i18n/ is left out. One commit is added on top of
# GitHub's main (never a force push). Stops if a translated document changed since it was translated.
#   sh build/export-github.sh          prepare the commit and show it
#   sh build/export-github.sh --push   also push it
set -eu
cd "$(git rev-parse --show-toplevel)"
remote=${GITHUB_URL:-https://github.com/ad-go/oneq}
src=$(git rev-parse HEAD)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

git show "$src:i18n/en/SOURCES" | tr -d '\r' > "$tmp/sources"
stale=0
while read -r hash path; do
	[ "$(git rev-parse "$src:$path")" = "$hash" ] || { echo "translation out of date: $path (update i18n/en/$path and its line in i18n/en/SOURCES)"; stale=1; }
done < "$tmp/sources"
# a document with Romanian letters and no translation must not go out
for path in $(git ls-tree -r --name-only "$src" | grep '\.md$' | grep -v -e '^i18n/' -e '/third_party/'); do
	if git show "$src:$path" | grep -q -e 'ă' -e 'ș' -e 'ț' && ! git cat-file -e "$src:i18n/en/$path" 2>/dev/null; then
		echo "no English translation: $path"
		stale=1
	fi
done
[ $stale = 0 ] || exit 1

git fetch -q --no-tags "$remote" main
parent=$(git rev-parse FETCH_HEAD)
last=$(git log -1 --format=%B "$parent" | sed -n 's/^Source: //p')
[ -n "$last" ] || last=$parent
git merge-base --is-ancestor "$last" "$src" || { echo "GitHub's main has commits that did not come from here: stopping"; exit 1; }

export GIT_INDEX_FILE="$tmp/index"
git read-tree "$src"
while read -r hash path; do
	git update-index --cacheinfo "100644,$(git rev-parse "$src:i18n/en/$path"),$path"
done < "$tmp/sources"
git rm -q -r --cached i18n
tree=$(git write-tree)
unset GIT_INDEX_FILE
[ "$tree" != "$(git rev-parse "$parent^{tree}")" ] || { echo "GitHub is up to date"; exit 0; }

commit=$({
	git log -1 --format=%s "$src"
	echo
	git log --reverse --format='- %s' "$last..$src"
	echo
	echo "Source: $src"
} | git commit-tree "$tree" -p "$parent")
git diff --stat "$parent" "$commit" | tail -5
if [ "${1:-}" = --push ]; then
	git push "$remote" "$commit:refs/heads/main"
else
	echo "not pushed (use --push): $commit"
fi

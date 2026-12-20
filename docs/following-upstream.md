# Following fleet-oss from your copy

A repo made with **Use this template** starts with its own history, so Git can't merge later fleet-oss changes into it. Link the two histories once, and an ordinary `git merge` works from then on.

Skip this if you deleted `src/` and only use the release binaries. `fleet self-update` is enough for you.

## Link once

Run this in your copy, on a clean `main`:

```sh
git remote add --no-tags upstream https://github.com/Raghav-56/fleet-oss.git
git remote set-url --push upstream DISABLED   # your repo is private: never push it there
git fetch upstream

# Your first commit has the same files as the fleet-oss commit you started from. Find that commit.
first=$(git rev-list --max-parents=0 HEAD)
start=$(git log upstream/main --format='%T %H' | grep "^$(git rev-parse "$first^{tree}")" | head -n 1 | cut -d' ' -f2)
echo "started from: ${start:?no match, see below}"

# Record it as merged. This changes none of your files.
git merge -s ours --allow-unrelated-histories -m "Link to fleet-oss" "$start"
git push
```

If there is no match, your first commit was not an exact copy. Set `start` by hand to the newest fleet-oss commit from before you made your copy (`git log upstream/main`), then run the merge.

On your other machines, run only the two `git remote` lines. If you merge the link through a pull request, use a merge commit. Squashing or rebasing drops the link. The same goes for every update below.

## Get updates

```sh
git fetch upstream
git log --oneline HEAD..upstream/main    # what is new
git diff HEAD...upstream/main            # read it: this code runs on your machines
git switch -c update-fleet
git merge upstream/main
cargo test && cargo run -- check
```

Then merge the branch into `main` and push.

Conflicts usually come from the example files you replaced. Keep your side for `inventory/`, `ssh/` and `docs/machines/`:

```sh
git checkout --ours -- <file> && git add <file>   # you edited it
git rm <file>                                     # you deleted it
```

If an update adds a new example file there, delete it.

## Send a fix back

Don't open the pull request from your private copy, because its history holds your inventory. Fork fleet-oss, clone the fork to another folder, and make the change there. Check the diff, the commit message and your Git email for private details before you push.

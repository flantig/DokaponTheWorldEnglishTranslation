#!/usr/bin/env bash
# Read-only re-derivation of the F173 landing facts from the pinned PRE and POST
# images and the public ui-fit profile. Prints one fact per line; writes only
# into its own scratch directory, which it removes. Needs dd, xxd, od, cmp, jq
# and gawk. Expected output is recorded in
# evidence/image-layout-f173-ownership-rederivation.json.
set -euo pipefail

if (($# != 3)); then
  printf 'Usage: %s PRE_ISO POST_ISO UI_FIT_PROFILE_JSON\n' "$0" >&2
  exit 2
fi
pre_iso=$1 post_iso=$2 profile=$3
work=$(mktemp -d "${TMPDIR:-/tmp}/dokapon-f173-rederivation.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$work"

# The executable file starts at LBA 319. 2484 sectors hold the 4,430,000-byte
# retail ELF, its sector padding and the 320-sector stream blob.
for side in pre post; do
  iso=$pre_iso
  [[ $side == post ]] && iso=$post_iso
  printf 'image %s %s\n' "$side" "$(sha256sum "$iso" | cut -c1-64)"
  dd if="$iso" of="$side.slpm" bs=2048 skip=319 count=2484 status=none
  tail -c $((0xa0000)) "$side.slpm" >"$side.blob"
  head -c 4430000 "$side.slpm" >"$side.elf"
  for part in slpm blob elf; do
    printf 'region %s.%s %s\n' "$side" "$part" "$(sha256sum "$side.$part" | cut -c1-64)"
  done
  od -An -v -tu1 -w1 "$side.blob" |
    gawk -v side="$side" '$1 != 0 { last = NR } END { printf "highwater %s used=0x%x cursor=0x%x\n", side, last, int((last + 15) / 16) * 16 }'
done
printf 'profile %s source=%s target=%s\n' "$(sha256sum "$profile" | cut -c1-64)" \
  "$(jq -r .source_sha256 "$profile")" "$(jq -r .target_sha256 "$profile")"
jq -r '[.edits[] | select(.finding == "F172" or .finding == "F173") | (.after_hex | length / 2)] | "records F172+F173 count=\(length) bytes=\(add)"' "$profile"

printf 'pre tail 0x8b658 %s\n' "$(xxd -s $((0x8b658)) -l 16 -p pre.blob)"
printf 'post padding 0x8b664..0x8b670 %s\n' "$(xxd -s $((0x8b664)) -l 12 -p post.blob)"
cmp -l pre.blob post.blob |
  gawk '{ o = $1 - 1; n++; if (min == "" || o < min) min = o; if (o > max) max = o; if (o >= 0x8b664) above++ }
        END { printf "blob diffs total=%d at_or_above_0x8b664=%d min=0x%x max=0x%x\n", n, above, min, max }'

# The profile records each edit at an ISO offset; the blob starts at 0x4d9800.
for offset in 0x564e70 0x564ec0; do
  before=$(jq -r --arg o "$offset" '.edits[] | select(.offset == $o) | .before_hex' "$profile")
  after=$(jq -r --arg o "$offset" '.edits[] | select(.offset == $o) | .after_hex' "$profile")
  length=$((${#before} / 2)) at=$((offset - 0x4d9800))
  pre_hex=$(xxd -s "$at" -l "$length" -p pre.blob | tr -d '\n')
  post_hex=$(xxd -s "$at" -l "$length" -p post.blob | tr -d '\n')
  printf 'profile edit %s finding=%s blob=0x%x bytes=%d before_zero=%s before_is_pre=%s after_is_post=%s\n' \
    "$offset" "$(jq -r --arg o "$offset" '.edits[] | select(.offset == $o) | .finding' "$profile")" "$at" "$length" \
    "$([[ -z ${before//0/} ]] && echo yes || echo no)" \
    "$([[ $before == "$pre_hex" ]] && echo yes || echo no)" \
    "$([[ $after == "$post_hex" ]] && echo yes || echo no)"
done

# 32-bit little-endian words pointing into the landing neighbourhood, at every byte shift.
for file in pre.elf post.elf pre.blob post.blob; do
  hits=$(for shift in 0 1 2 3; do
    od -A o -v -tx4 -w4 -j "$shift" "$file" |
      gawk -v shift="$shift" 'NF == 2 { v = strtonum("0x" $2); if (v >= 0x0408b664 && v < 0x0408b7a0) printf " shift%d@0x%x=0x%08x", shift, strtonum("0" $1), v }'
  done)
  printf 'pointer words %s:%s\n' "$file" "${hits:- none}"
done

# lui plus a low half (ori, addiu, load or store) on the same register within 16
# words, forming an address in the neighbourhood or its blob offset. ELF file
# offset 0 is VMA 0xfff80. The scan does not stop when the register is reused.
for file in pre.elf post.elf; do
  hits=$(od -A d -v -tx4 -w4 "$file" | gawk '
    NF == 2 { w[n++] = strtonum("0x" $2) }
    END {
      for (i = 0; i < n; i++) {
        if (rshift(w[i], 26) != 15) continue
        rt = and(rshift(w[i], 16), 31); hi = and(w[i], 0xffff) * 65536
        for (j = i + 1; j <= i + 16 && j < n; j++) {
          op = rshift(w[j], 26); imm = and(w[j], 0xffff)
          if (and(rshift(w[j], 21), 31) != rt) continue
          if (op == 13) v = or(hi, imm)
          else if (op == 9 || (op >= 32 && op <= 46)) { s = imm; if (s >= 32768) s -= 65536; v = hi + s; if (v < 0) v += 4294967296; if (v > 4294967295) v -= 4294967296 }
          else continue
          if ((v >= 0x0408b664 && v < 0x0408b7a0) || (v >= 0x8b664 && v < 0x8b7a0)) printf " lui@0x%x+op%d@0x%x=0x%x", 0xfff80 + i * 4, op, 0xfff80 + j * 4, v
        }
      }
    }')
  printf 'lui pairs %s:%s\n' "$file" "${hits:- none}"
  hits=$(od -A d -v -tx4 -w4 "$file" | gawk 'NF == 2 { x = strtonum("0x" $2); imm = and(x, 0xffff); if (rshift(x, 26) == 13 && imm >= 0xb664 && imm < 0xb7a0) printf " 0x%x=0x%08x", 0xfff80 + $1, x }')
  printf 'ori imm16 in [0xb664,0xb7a0) %s:%s\n' "$file" "${hits:- none}"
done

# The lookup wrapper at 0x4ac3f0: which of its 32 words changed.
for vma in $(seq $((0x4ac3f0)) 4 $((0x4ac46c))); do
  a=$(xxd -s $((vma - 0xfff80)) -l 4 -e pre.elf | gawk '{ print $2 }')
  b=$(xxd -s $((vma - 0xfff80)) -l 4 -e post.elf | gawk '{ print $2 }')
  [[ $a == "$b" ]] || printf 'wrapper changed 0x%x %s -> %s\n' "$vma" "$a" "$b"
done
printf 'wrapper words pre %s\n' "$(xxd -s $((0x4ac3f0 - 0xfff80)) -l 128 -p pre.elf | tr -d '\n' | sha256sum | cut -c1-64)"

# The F173 payload: four {key, value} pairs, a zero key, then four strings.
printf 'payload map %s\n' "$(od -An -v -tx4 -w4 -j $((0x8b6c0)) -N 36 post.blob | tr -s ' \n' ' ')"
xxd -s $((0x8b6e4)) -l $((0x8b7a0 - 0x8b6e4)) -p post.blob | tr -d '\n' | fold -w4 |
  gawk '$1 == "00f8" { printf "payload END control at blob 0x%x\n", 0x8b6e4 + (NR - 1) * 2 }'
for key in 0x2da64 0x2dba0 0x2f088 0x2e96c; do
  printf 'key target blob %s pre=%s post=%s\n' "$key" "$(xxd -s $((key)) -l 6 -p pre.blob)" "$(xxd -s $((key)) -l 6 -p post.blob)"
done

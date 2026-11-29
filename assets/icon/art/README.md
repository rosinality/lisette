# Icon art

lisette's app icon paintings, in the Korean ink-painting style (수묵화) of
its sibling apps Flora, Liane and artty: one full-bleed 1024 px square of ink
on true black. macOS applies the rounded shape. Each painting's prompt is in
its `prompt.txt`; the two style references were artty's `prompt/dark.png` and
Flora's `mollgol/dark.png`.

- `plumkey/`: the icon in use (named in `CURRENT`). An old key whose bow is a
  five-petalled plum blossom (매화) in pale golden wash, with a grey-white
  side-brush shaft.

Candidates not kept: a fish-shaped padlock (물고기 자물쇠), a bold white key,
and a closed lotus bud.

The paintings are kept without the seal; `../add_seal.py` stamps the vermilion
seal 리제트 at build time. `scripts/make-icon.sh` builds
assets/icon/{Assets.car,lisette.icns,AppIcon_1024.png}, and
`scripts/make-bundle.sh` copies them into target/lisette.app.

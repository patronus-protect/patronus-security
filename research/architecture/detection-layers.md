# Detection layers in Ark Core and Ark

Target architecture, agreed with the owner on 2026-12-11. Code that changes a layer must follow it; where today's code still differs, the difference is a gap to close, not a second valid design.

## Common to both

- Three layers, always in this order: **L1 → L2 → L3**. Each layer can run or not: all three, none, or any subset.
- **L1** = rules + L1 models.
- L1 **can** promote, but does not have to: if only L1 runs, or the thresholds say so, L1 decides alone.
- **L3 can run alone.**

## Ark Core (MIT) — L1 → L3

```mermaid
flowchart LR
    T([Text]) --> L1[L1<br/>rules + L1 model<br/>per 512-token chunk, overlap 64]
    L1 -- any chunk attack --> A([attack])
    L1 -- all chunks benign --> B([benign])
    L1 -- unsure chunks --> S[merge unsure chunks<br/>+128 tokens context]
    S --> L3[L3 Wolf<br/>2048-token windows, overlap 64<br/>smoothmax, own threshold]
    L3 --> D([decision])
```

- Promotion L1 → L3 runs for **every** text; there is no minimum text length any more.
- L3 runs exactly as its model card says: 2048-token windows, overlap, smoothmax. Its threshold is configurable.
- **L1 and L3 thresholds are independent.** Changing one never moves the other.

## Ark (AGPL) — L1 → L2 → L3 (NTDB runtime engine)

```mermaid
flowchart LR
    T([Text]) --> L1[L1<br/>same as Ark Core]
    L1 -- clear attack --> A([attack])
    L1 -- clear benign --> B([benign])
    L1 -- everything else<br/>(no promotion of parts) --> L2[L2<br/>whole text → chunks<br/>dynamic length, e.g. 256 … 2048 tokens]
    L2 --> E0[NTDB 0 + promoter<br/>per chunk]
    E0 -- exit --> R[chunk result]
    E0 -- continue --> W4[Wolf layers 1–4] --> E4[NTDB 4 + promoter] 
    E4 -- exit --> R
    E4 -- continue --> W10[Wolf 5–10] --> E10[NTDB 10 + promoter]
    E10 -- exit --> R
    E10 -- continue --> W16[Wolf 11–16] --> E16[NTDB 16 + promoter]
    E16 -- exit --> R
    E16 -- continue --> W22[Wolf 17–22<br/>full L3 on its token window] --> R
    R --> SM[smoothmax over all chunks] --> D([document decision])
```

- **L1** is the same as in Ark Core. When L2 is active, L1 only filters out the clear attacks and the clear benign texts (then L2/L3 do not run). It does **not** promote parts of a text.
- **L2** takes the whole text and cuts it into chunks (layer-0 chunking). The chunks go into the **NTDB runtime engine** (L3).
- In the engine, NTDB heads sit at Wolf layers **0, 4, 10, 16**. After each, a **promoter decides per chunk** whether that chunk exits there or continues deeper.
- **Chunk length is dynamic**: today 256 tokens; it must also work with 2048-token chunks (Wolf's window). An NTDB may be a plain MLP instead of the full ensemble.
- L3 (the rest of Wolf) runs on its fixed token window. **A chunk's result is the result at the layer where it exits.**
- **Document result = smoothmax over all chunk results**, as before. Union / L2-only / L3-only views go away.
- The old path (Union, joint-v3 arbitration) is **deprecated, not removed**: other pipelines (e.g. Lion Warden) still use it.

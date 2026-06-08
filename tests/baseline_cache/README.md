# Baseline Cache

Pre-computed baseline eval results for skipping the 12-minute vLLM v0.22.0 container during local development and CI.

## How it works

`CACHEON_BASELINE_CACHE_DIR` (added to `validator/config.py`) enables persistent baseline caching:

- On **first run** with a given `(block_hash, baseline_digest, PROMPT_ENGINE_VERSION)`:
  - The vLLM baseline container runs as normal
  - `BaselineCache` is serialized to `{cache_dir}/{cache_key}.json`
- On **subsequent runs** with the same key: the JSON is loaded directly, skipping the container entirely (~12 min saved)

## Cache key derivation

```python
raw = f"{block_hash}:{baseline_digest}:v{PROMPT_ENGINE_VERSION}:eval"
cache_key = sha256(raw.encode()).hexdigest()[:16]
```

## File format

Each `.json` file is the output of `BaselineCache.to_dict()`:

```json
{
  "cache_key": "<16-char hex>",
  "results": [
    {
      "tokens": ["▁Hello", "▁world", ...],
      "top_logprobs": [[{"▁Hello": -0.12, ...}], ...],
      "ttft_s": 0.195,
      "throughput_tps": 92.3,
      "output_tokens": 512,
      "decode_elapsed_secs": [0.011, 0.012, ...]
    },
    ...
  ]
}
```

## Generating a cache file

Run a full validator eval with `--baseline-cache-dir` pointed here:

```bash
python3 scripts/run_validator_eval.py \
  --block-hash 0xdeadbeef1234567890abcdef \
  --miner-image <your-image> \
  --model-volume /path/to/Qwen2.5-72B-Instruct \
  --gpu-count 8 \
  --state-dir /tmp/state-eval \
  --baseline-cache-dir /path/to/cacheon/tests/baseline_cache
```

The file `tests/baseline_cache/<cache_key>.json` will be written after the baseline completes.

## Using the cache

```bash
export CACHEON_BASELINE_CACHE_DIR=/path/to/cacheon/tests/baseline_cache
python3 scripts/run_validator_eval.py ...
# OR
python3 -m validator.gpu_eval  # reads CACHEON_BASELINE_CACHE_DIR from env
```

## Notes

- The cache is block-hash-specific: different block hashes generate different prompts, so different cache files
- For local dev/CI with a fixed test block hash, one cache file covers all test runs
- The file is ~5-50 MB depending on `EVAL_PROMPT_COUNT` and `top_logprobs` depth

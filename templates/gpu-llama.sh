# A small model on one card, for the proof in docs/OPERATING.md, "GPU services". The first run ends its own server as a
# crash would, a minute after it answered. The server prints more lines than service_logs gives, so what this script
# finds is kept on the volume, and all of it is printed again once the model has answered.
model=/data/Qwen3-0.6B-Q8_0.gguf
from=https://huggingface.co/ggml-org/Qwen3-0.6B-GGUF/resolve/afe8ad3577aa22500b3cd1c880f153b3b0e1cae8/Qwen3-0.6B-Q8_0.gguf
sha256=361cc68159042c36ebff7715dc5a2e4612153e88f3e9c9c234820849d6dc9e1d

say() { echo "run $run $*" | tee -a /data/found; }
used() { nvidia-smi --query-gpu=pci.bus_id,memory.used --format=csv,noheader; }

serve() {
  run=$(($(wc -l 2>/dev/null </data/runs || echo 0) + 1))
  date -u >>/data/runs
  say "before the model, memory in use on the card: $(used)"

  if ! [ -e "$model" ]; then
    say "downloads the model"
    curl -sSfL --retry 5 -C - -o "$model.part" "$from" || exit 1
    sha256sum -c <<<"$sha256  $model.part" || { rm -f "$model.part"; exit 1; }
    mv "$model.part" "$model"
  fi

  /app/llama-server --host 0.0.0.0 --port 8000 -ngl 99 -m "$model" &
  server=$!
  until curl -sf localhost:8000/health >/dev/null; do
    kill -0 "$server" 2>/dev/null || { say "the server ended"; exit 1; }
    sleep 1
  done
  say "with the model, memory in use on the card: $(used)"
  ask='{"messages": [{"role": "user", "content": "Name three colours. /no_think"}], "max_tokens": 40}'
  say "the model says: $(curl -s localhost:8000/v1/chat/completions -d "$ask" | grep -o '"content":"[^"]*"' | head -c 300)"
  echo "FOUND SO FAR"
  tail -n 40 /data/found
  if [ "$run" = 1 ]; then
    sleep 60
    say "kills its server"
    kill -9 "$server"
  fi
  wait "$server"
}

# The container's first process only waits for the signal of a stop: bash can lose one that comes during a $( ).
stay() {
  trap 'exit 0' TERM
  serve &
  wait "$!"
}
stay

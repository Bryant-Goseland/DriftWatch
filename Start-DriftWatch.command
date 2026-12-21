#!/bin/zsh
cd "${0:A:h}" || exit 1
url=http://127.0.0.1:8000/
ready() {
  /usr/bin/curl -fs --max-time 2 "$url" | /usr/bin/grep -q '<title>DriftWatch'
}
if ready; then
  /usr/bin/open "$url"
  exit 0
fi
if [[ ! -x .venv/bin/python ]]; then
  echo "Set up the local web app using the steps in README.md first."
  exit 1
fi
echo "Keep this window open while using DriftWatch. Press Control-C to stop."
(
  for attempt in {1..40}; do
    sleep 0.25
    if ready; then
      /usr/bin/open "$url"
      exit
    fi
  done
) &
exec .venv/bin/python server.py

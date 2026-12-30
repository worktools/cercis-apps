
{}
  :app $ {}
    :slug |notes
    :name "|Calcit Full-Stack Notes"
    :api-prefix |/api/
  :build $ {}
    :frontend-cmd "|calcit calcit.cirru --entry web js && npx vite build --base=${VITE_BASE_URL:-/}"
    :frontend-dir |dist
    :wasm-cmd "|calcit calcit.cirru wasi --world http --entry http --output build/program.wasm"
    :wasm-file |build/program.wasm
    :migrations-dir |migrations
  :test $ {}
    :local-cmd "|calcit calcit.cirru --check-only"
    :health-path |/api/health
    :expect-status 200
    :scenarios-dir |tests
  :auth $ {}
    :mode |cercis-users
    :allow-signup true
    :protect-api |required
  :runtime $ {}
    :allowed-egress-origins $ []

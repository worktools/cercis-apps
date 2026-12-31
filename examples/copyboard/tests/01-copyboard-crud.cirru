{}
  :name "|copyboard auth gate + text/image snippet CRUD + pin toggle"
  :steps $ []
    {} (:name "|anonymous /api/snippets is blocked with 401")
      :method |GET
      :path |/api/snippets
      :expect-status 401
    {} (:name "|register isolated test user via /_cercis/auth/register")
      :method |POST
      :path |/_cercis/auth/register
      :body $ {} (:username |copyboard_verify_user) (:email |verify@example.com) (:password |verify-pass-1234)
      :expect-status 201
      :expect-json $ {} (:ok true)
      :capture $ {} (:token |token)
    {} (:name "|list snippets with Bearer token")
      :method |GET
      :path |/api/snippets
      :headers $ {} (:Authorization "|Bearer {{token}}")
      :expect-status 200
      :expect-json $ {} (:ok true)
      :capture $ {} (:initial-count |snippets.length)
    {} (:name "|create a text snippet on CoW branch")
      :method |POST
      :path |/api/snippets
      :headers $ {} (:Authorization "|Bearer {{token}}")
      :body $ {} (:kind |text) (:content "|hello from cercis copyboard")
      :expect-status 201
      :expect-json $ {} (:ok true)
        :snippet $ {} (:kind |text) (:content "|hello from cercis copyboard") (:owner |copyboard_verify_user) (:pinned false)
      :capture $ {} (:text-id |snippet.id)
    {} (:name "|create an image snippet reference on CoW branch")
      :method |POST
      :path |/api/snippets
      :headers $ {} (:Authorization "|Bearer {{token}}")
      :body $ {} (:kind |image) (:content "|screenshot") (:file_name |clip.png) (:mime_type |image/png) (:file_size 2048) (:file_url "|https://cos-sh.tiye.me/cercis/copyboard/demo.png")
      :expect-status 201
      :expect-json $ {} (:ok true)
        :snippet $ {} (:kind |image) (:file_name |clip.png) (:owner |copyboard_verify_user)
      :capture $ {} (:img-id |snippet.id)
    {} (:name "|verify snippet count increased by 2")
      :method |GET
      :path |/api/snippets
      :headers $ {} (:Authorization "|Bearer {{token}}")
      :expect-status 200
      :assert-expr "|snippets.length == initial-count + 2"
    {} (:name "|pin and update text snippet via PATCH")
      :method |PATCH
      :path |/api/snippets/{{text-id}}
      :headers $ {} (:Authorization "|Bearer {{token}}")
      :body $ {} (:pinned true) (:content "|updated copyboard text")
      :expect-status 200
      :expect-json $ {} (:ok true)
        :snippet $ {} (:pinned true) (:content "|updated copyboard text")
    {} (:name "|delete text snippet")
      :method |DELETE
      :path |/api/snippets/{{text-id}}
      :headers $ {} (:Authorization "|Bearer {{token}}")
      :expect-status 200
      :expect-json $ {} (:ok true)
    {} (:name "|delete image snippet")
      :method |DELETE
      :path |/api/snippets/{{img-id}}
      :headers $ {} (:Authorization "|Bearer {{token}}")
      :expect-status 200
      :expect-json $ {} (:ok true)
    {} (:name "|verify snippet count returned cleanly to baseline")
      :method |GET
      :path |/api/snippets
      :headers $ {} (:Authorization "|Bearer {{token}}")
      :expect-status 200
      :assert-expr "|snippets.length == initial-count"

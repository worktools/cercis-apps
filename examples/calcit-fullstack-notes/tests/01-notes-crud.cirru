
{}
  :name "|notes auth gate, CRUD & legacy data compatibility"
  :steps $ []
    {} (:name "|anonymous /api/notes is blocked with 401")
      :method |GET
      :path |/api/notes
      :expect-status 401
    {} (:name "|register isolated test user via /_cercis/auth/register")
      :method |POST
      :path |/_cercis/auth/register
      :body $ {} (:username |cercis_verify_user) (:email |verify@example.com) (:password |verify-pass-1234)
      :expect-status 201
      :expect-json $ {} (:ok true)
      :capture $ {} (:token |token)
    {} (:name "|existing prod notes remain readable with Bearer token")
      :method |GET
      :path |/api/notes
      :headers $ {} (:Authorization "|Bearer {{token}}")
      :expect-status 200
      :expect-json $ {} (:ok true)
      :capture $ {} (:initial-count |notes.length)
    {} (:name "|create a regression note on isolated CoW branch")
      :method |POST
      :path |/api/notes
      :headers $ {} (:Authorization "|Bearer {{token}}")
      :body $ {} (:title "|regression-probe") (:tag |test)
      :expect-status 201
      :expect-json $ {} (:ok true)
        :note $ {} (:title "|regression-probe") (:tag |test)
    {} (:name "|note count incremented without losing legacy rows")
      :method |GET
      :path |/api/notes
      :headers $ {} (:Authorization "|Bearer {{token}}")
      :expect-status 200
      :assert-expr "|notes.length == initial-count + 1"

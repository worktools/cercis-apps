
{}
  :name "|notes auth gate + full CRUD (create, read, update, delete)"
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
    {} (:name "|create a note with title, body, and tag on CoW branch")
      :method |POST
      :path |/api/notes
      :headers $ {} (:Authorization "|Bearer {{token}}")
      :body $ {} (:title "|regression-probe") (:body "|initial body text") (:tag |test)
      :expect-status 201
      :expect-json $ {} (:ok true)
        :note $ {} (:title "|regression-probe") (:body "|initial body text") (:tag |test) (:done false) (:owner |cercis_verify_user)
      :capture $ {} (:created-id |note.id)
    {} (:name "|verify note count increased after create")
      :method |GET
      :path |/api/notes
      :headers $ {} (:Authorization "|Bearer {{token}}")
      :expect-status 200
      :assert-expr "|notes.length == initial-count + 1"
    {} (:name "|update title, body, tag, and done flag via PATCH")
      :method |PATCH
      :path |/api/notes/{{created-id}}
      :headers $ {} (:Authorization "|Bearer {{token}}")
      :body $ {} (:title "|regression-probe-updated") (:body "|updated body text") (:tag |done-tag) (:done true)
      :expect-status 200
      :expect-json $ {} (:ok true)
        :note $ {} (:title "|regression-probe-updated") (:body "|updated body text") (:tag |done-tag) (:done true)
    {} (:name "|delete created note via DELETE")
      :method |DELETE
      :path |/api/notes/{{created-id}}
      :headers $ {} (:Authorization "|Bearer {{token}}")
      :expect-status 200
      :expect-json $ {} (:ok true)
    {} (:name "|verify note count returned to initial count without losing legacy rows")
      :method |GET
      :path |/api/notes
      :headers $ {} (:Authorization "|Bearer {{token}}")
      :expect-status 200
      :assert-expr "|notes.length == initial-count"

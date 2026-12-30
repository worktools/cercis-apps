
{}
  :name "|notes CRUD & legacy data compatibility"
  :steps $ []
    {} (:name "|existing prod notes remain readable")
      :method |GET
      :path |/api/notes
      :expect-status 200
      :expect-json $ {} (:ok true)
      :capture $ {} (:initial-count |notes.length)
    {} (:name "|create a regression note on isolated CoW branch")
      :method |POST
      :path |/api/notes
      :body $ {} (:title "|regression-probe") (:tag |test)
      :expect-status 201
      :expect-json $ {} (:ok true)
        :note $ {} (:title "|regression-probe") (:tag |test)
    {} (:name "|note count incremented without losing legacy rows")
      :method |GET
      :path |/api/notes
      :expect-status 200
      :assert-expr "|notes.length == initial-count + 1"

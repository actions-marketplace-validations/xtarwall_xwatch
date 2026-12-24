ActiveRecord::Schema[7.2].define(version: 2026_12_01_000000) do
  create_table "users", force: :cascade do |t|
    t.string "email", null: false
    t.string "role", null: false, default: "member"
    t.bigint "owner_id"
  end
end

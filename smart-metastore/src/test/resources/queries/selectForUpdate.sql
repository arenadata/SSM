SELECT id, status
FROM tableName
WHERE (id = (:id))
LIMIT 1
FOR UPDATE

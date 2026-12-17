<?php // @route  reads request input: listed
require __DIR__ . '/../lib/db.php';
$id = (int) $_GET['id'];
echo json_encode(db()->query("SELECT email FROM users WHERE id = $id")->fetch());

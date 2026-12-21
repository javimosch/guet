<?php
$pdo = new PDO('mysql:host=db;dbname=app;charset=utf8mb4', 'u', 'p');
$st = $pdo->prepare('SELECT * FROM users WHERE id = ?');
$st->execute([$_GET['id']]);

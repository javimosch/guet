<?php
// $q = mysqli_real_escape_string($db, 'ignored: comment');
$q = mysqli_real_escape_string($db, $_GET['q']);
$rows = $db->query("SELECT * FROM docs WHERE title LIKE '%$q%'");

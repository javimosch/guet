<?php
$o = shell_exec("convert " . escapeshellarg($_SERVER["argv"][1]));

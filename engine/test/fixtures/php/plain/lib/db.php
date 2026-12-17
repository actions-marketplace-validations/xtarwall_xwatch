<?php
function db(): PDO
{
    return new PDO('sqlite::memory:');
}

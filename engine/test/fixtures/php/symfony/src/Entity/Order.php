<?php

namespace App\Entity;

use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity]
class Order
{
    public function getOwner(): ?User
    {
        return null;
    }
}

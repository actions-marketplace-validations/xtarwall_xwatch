<?php

namespace App\Controller;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Routing\Attribute\Route;

class LoginController extends AbstractController
{
    #[Route('/login', name: 'app_login', methods: ['POST'])] // @route  sign-in: credentials, no rate limit
    public function login(Request $request, UserPasswordHasherInterface $hasher): JsonResponse
    {
        $data = $request->toArray();
        $user = $this->users->findOneBy(['email' => $data['email']]);
        if (!$user || !$hasher->isPasswordValid($user, $data['password'])) {
            return new JsonResponse(null, 401);
        }
        return new JsonResponse(['ok' => true]);
    }
}

<?php

namespace App\Controller;

use App\Entity\Order;
use App\Entity\User;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\CurrentUser;

#[Route('/account')]
class AccountController extends AbstractController
{
    #[Route('/orders/{id}', methods: ['GET'])] // @route  weak: signed in (access_control) but reads any order
    public function order(Order $order): JsonResponse
    {
        return $this->json($order);
    }

    #[Route('/orders/{id}/mine', methods: ['GET'])] // @route  safe twin: owner checked
    public function myOrder(Order $order, #[CurrentUser] User $user): JsonResponse
    {
        if ($order->getOwner() !== $user) {
            throw $this->createAccessDeniedException();
        }
        return $this->json($order);
    }

    #[Route('/profile', name: 'profile_update', methods: ['POST'])] // @route  safe: form validated
    public function profile(Request $request, EntityManagerInterface $em): JsonResponse
    {
        $form = $this->createForm(ProfileType::class, $this->getUser());
        $form->handleRequest($request);
        if ($form->isSubmitted() && $form->isValid()) {
            $em->flush();
        }
        return $this->json(['ok' => true]);
    }
}

<?php

namespace App\Controller;

use Symfony\Component\HttpFoundation\JsonResponse;

class HealthController
{
    public function check(): JsonResponse
    {
        return new JsonResponse(['ok' => true]);
    }

    public function feed(): JsonResponse
    {
        return new JsonResponse([]);
    }

    /**
     * @Route("/legacy", methods={"GET"}) @route  docblock annotation: listed, never read
     */
    public function legacy(): JsonResponse
    {
        return new JsonResponse([]);
    }
}

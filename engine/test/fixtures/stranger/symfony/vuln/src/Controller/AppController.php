<?php

namespace App\Controller;

use Doctrine\DBAL\Connection;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Contracts\HttpClient\HttpClientInterface;

class AppController extends AbstractController
{
    public function __construct(private Connection $db, private HttpClientInterface $client)
    {
    }

    #[Route('/admin/role', methods: ['POST'])]
    public function setRole(Request $request): Response
    {
        $this->db->executeStatement('UPDATE users SET role = ? WHERE id = ?', [$request->request->get('role'), $request->request->get('user_id')]);
        return new Response(null, 204);
    }

    #[Route('/api/ping', methods: ['GET'])]
    public function ping(Request $request): Response
    {
        $host = $request->query->get('host');
        return new Response(shell_exec('ping -c 1 ' . $host));
    }

    #[Route('/api/preview', methods: ['GET'])]
    public function preview(Request $request): Response
    {
        $url = $request->query->get('url');
        return new Response($this->client->request('GET', $url)->getContent());
    }

    #[Route('/api/users/{id}', methods: ['GET'])]
    public function user(int $id): JsonResponse
    {
        return $this->json($this->db->fetchAssociative('SELECT id, email, role FROM users WHERE id = ?', [$id]));
    }
}

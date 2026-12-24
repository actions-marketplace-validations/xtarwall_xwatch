<?php

namespace App\Controller;

use Doctrine\DBAL\Connection;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Process\Process;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Symfony\Contracts\HttpClient\HttpClientInterface;

#[IsGranted('IS_AUTHENTICATED_FULLY')]
class AppController extends AbstractController
{
    private const ALLOWED_HOSTS = ['api.example.com', 'cdn.example.com'];

    public function __construct(private Connection $db, private HttpClientInterface $client)
    {
    }

    #[Route('/admin/role', methods: ['POST'])]
    #[IsGranted('ROLE_ADMIN')]
    public function setRole(Request $request): Response
    {
        $this->db->executeStatement('UPDATE users SET role = ? WHERE id = ?', [$request->request->get('role'), $request->request->get('user_id')]);
        return new Response(null, 204);
    }

    #[Route('/api/ping', methods: ['GET'])]
    public function ping(Request $request): Response
    {
        $process = new Process(['ping', '-c', '1', $request->query->get('host')]);
        $process->run();
        return new Response($process->getOutput());
    }

    #[Route('/api/preview', methods: ['GET'])]
    public function preview(Request $request): Response
    {
        $url = $request->query->get('url');
        if (!in_array(parse_url($url, PHP_URL_HOST), self::ALLOWED_HOSTS, true)) {
            return new Response(null, 400);
        }
        return new Response($this->client->request('GET', $url)->getContent());
    }

    #[Route('/api/users/{id}', methods: ['GET'])]
    public function user(int $id): JsonResponse
    {
        return $this->json($this->db->fetchAssociative('SELECT id, email, role FROM users WHERE id = ? AND owner_id = ?', [$id, $this->getUser()->getId()]));
    }
}

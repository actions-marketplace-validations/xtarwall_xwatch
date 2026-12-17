<?php

namespace App\Controller;

use Stripe\StripeClient;
use Stripe\Webhook;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Symfony\Contracts\HttpClient\HttpClientInterface;

class ApiController extends AbstractController
{
    public function __construct(private HttpClientInterface $http, private string $llmKey, private string $stripeKey, private string $whsec, private EventLog $events)
    {
    }

    #[Route('/api/assist', methods: ['POST'])] // @route  weak: model call with no sign-in and no rate limit
    public function assist(Request $request): JsonResponse
    {
        $q = $request->toArray()['q'];
        $r = $this->http->request('POST', 'https://api.anthropic.com/v1/messages', ['headers' => ['x-api-key' => $this->llmKey], 'json' => ['model' => 'claude-fixture', 'max_tokens' => 200, 'messages' => [['role' => 'user', 'content' => $q]]]]);
        return new JsonResponse($r->toArray());
    }

    #[Route('/api/assist/member', methods: ['POST'])] // @route  safe twin: signed in
    #[IsGranted('IS_AUTHENTICATED_FULLY')]
    public function assistMember(Request $request): JsonResponse
    {
        $q = $request->toArray()['q'];
        $r = $this->http->request('POST', 'https://api.anthropic.com/v1/messages', ['headers' => ['x-api-key' => $this->llmKey], 'json' => ['model' => 'claude-fixture', 'max_tokens' => 200, 'messages' => [['role' => 'user', 'content' => $q]]]]);
        return new JsonResponse($r->toArray());
    }

    #[Route('/api/checkout', methods: ['POST'])] // @route  weak: payment with no sign-in, not idempotent
    public function checkout(Request $request): JsonResponse
    {
        $stripe = new StripeClient($this->stripeKey);
        $intent = $stripe->paymentIntents->create(['amount' => $request->toArray()['amount'], 'currency' => 'eur']);
        return new JsonResponse(['id' => $intent->id]);
    }

    #[Route('/api/webhooks/stripe', methods: ['POST'])] // @route  safe: signature verified, idempotent
    public function stripeWebhook(Request $request): JsonResponse
    {
        $event = Webhook::constructEvent($request->getContent(), $request->headers->get('stripe-signature'), $this->whsec);
        if ($this->events->alreadyProcessed($event->id)) {
            return new JsonResponse(null, 200);
        }
        return new JsonResponse(null, 200);
    }

    #[Route('/api/status')] // @route  no methods: answers every method (listed)
    public function status(): JsonResponse
    {
        return new JsonResponse(['ok' => true]);
    }
}

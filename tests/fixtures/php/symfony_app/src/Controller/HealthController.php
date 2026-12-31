<?php

namespace App\Controller;

use Symfony\Component\HttpFoundation\Response;

class HealthController
{
    public function __invoke(): Response
    {
        return new Response('ok');
    }
}

<?php

namespace App\Controller;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

#[IsGranted('ROLE_USER')]
class AccountController extends AbstractController
{
    #[Route('/account/{section?}', name: 'account', methods: ['GET'])]
    public function show(?string $section): Response
    {
        return $this->render('account.html.twig', ['section' => $section]);
    }
}

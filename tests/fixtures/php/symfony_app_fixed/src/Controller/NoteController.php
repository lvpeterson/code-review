<?php

namespace App\Controller;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use App\Entity\Note;
use App\Repository\NoteRepository;
use Doctrine\ORM\EntityManagerInterface;

#[Route('/notes')]
class NoteController extends AbstractController
{
    #[Route('', name: 'notes', methods: ['GET'])]
    public function index(): Response
    {
        return $this->render('notes.html.twig');
    }

    #[Route('/{id}', name: 'note_show', methods: ['GET'])]
    public function show(int $id, NoteRepository $notes): Response
    {
        return $this->json($notes->find($id));
    }

    #[Route('/{id}/delete', name: 'note_delete', methods: ['POST'])]
    public function delete(Note $note, EntityManagerInterface $em): Response
    {
        $em->remove($note);
        $em->flush();

        return $this->redirectToRoute('notes');
    }

    #[Route('', name: 'note_create', methods: ['POST'])]
    public function create(EntityManagerInterface $em): Response
    {
        $em->persist(new Note());
        $em->flush();

        return $this->redirectToRoute('notes');
    }

    #[Route('/{id}/export', name: 'note_export', methods: ['GET'])]
    public function export(Note $note): Response
    {
        $this->denyAccessUnlessGranted('ROLE_USER');

        return $this->json($note);
    }
}

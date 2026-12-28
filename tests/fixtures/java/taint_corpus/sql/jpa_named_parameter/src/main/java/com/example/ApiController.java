package com.example;

import jakarta.persistence.EntityManager;
import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    private final EntityManager em;

    public ApiController(EntityManager em) {
        this.em = em;
    }

    @GetMapping("/audit")
    public List<?> audit(@RequestParam String actor) {
        return em.createQuery("SELECT a FROM Audit a WHERE a.actor = :actor")
                .setParameter("actor", actor)
                .getResultList();
    }
}

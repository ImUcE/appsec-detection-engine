package com.appsec.engine.web.controller;

import org.springframework.web.bind.annotation.RequestBody;
import com.appsec.engine.core.event.SecurityEventDto;
import lombok.extern.slf4j.Slf4j;
import java.time.Instant;
import io.swagger.v3.oas.annotations.Operation;
import com.appsec.engine.core.event.SecurityEventRepository;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.web.bind.annotation.RequestMapping;
import jakarta.validation.Valid;
import com.appsec.engine.core.engine.RuleEngineService;
import org.springframework.web.bind.annotation.RestController;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import com.appsec.engine.core.event.SecurityEvent;
import org.springframework.web.bind.annotation.PostMapping;

@RestController
@RequestMapping("/api/events")
@RequiredArgsConstructor
@Slf4j
@Tag(name = "Events", description = "Ingest application security events")
public class SecurityEventController {

    private final SecurityEventRepository eventRepository;
    private final RuleEngineService ruleEngineService;

    @PostMapping
    @Operation(summary = "Ingest a security event")
    public ResponseEntity<Void> ingestEvent(@Valid @RequestBody SecurityEventDto eventDto) {
        log.debug("Received event: {}", eventDto.getEventType());

        // Mapper logic (manual for now to avoid MapStruct setup overhead)
        SecurityEvent event = SecurityEvent.builder()
                .timestamp(eventDto.getTimestamp() != null ? eventDto.getTimestamp() : Instant.now())
                .eventType(eventDto.getEventType())
                .principalId(eventDto.getPrincipal() != null ? eventDto.getPrincipal().getId() : null)
                .principalType(eventDto.getPrincipal() != null ? eventDto.getPrincipal().getType() : null)
                .sourceIp(eventDto.getSource() != null ? eventDto.getSource().getIp() : null)
                .userAgent(eventDto.getSource() != null ? eventDto.getSource().getUserAgent() : null)
                .action(eventDto.getAction())
                .resourceType(eventDto.getResource() != null ? eventDto.getResource().getType() : null)
                .resourceId(eventDto.getResource() != null ? eventDto.getResource().getId() : null)
                .resourceOwnerId(eventDto.getResource() != null ? eventDto.getResource().getOwnerId() : null)
                .metadata(eventDto.getMetadata())
                .build();

        // Persist
        eventRepository.save(event);

        // Async evaluation implies using @Async or just simple sequential for MVP
        // User requirements: "Ingest event -> Normalize -> Evaluate -> Generate alert"
        // Sequential is safer for data consistency in MVP.
        ruleEngineService.evaluate(event);

        return ResponseEntity.accepted().build();
    }
}

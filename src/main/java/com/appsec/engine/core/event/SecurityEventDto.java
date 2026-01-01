package com.appsec.engine.core.event;

import jakarta.validation.constraints.NotNull;
import java.time.Instant;
import java.util.Map;
import lombok.Data;

@Data
public class SecurityEventDto {

    @NotNull
    private Instant timestamp;

    @NotNull
    private String eventType;

    @NotNull
    private Principal principal;

    @NotNull
    private Source source;

    private String action;

    private Resource resource;

    private Map<String, Object> metadata;

    @Data
    public static class Principal {
        @NotNull
        private String id;
        private String type; // USER, SERVICE
        private String[] roles;
    }

    @Data
    public static class Source {
        private String ip;
        private String userAgent;
    }

    @Data
    public static class Resource {
        private String type;
        private String id;
        private String ownerId;
    }
}

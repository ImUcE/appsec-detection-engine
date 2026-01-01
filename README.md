# AppSec Detection Engine

A simple yet effective centralized detection engine for application-level security events. This tool helps you catch suspicious behavior like brute-force attacks or authorization probing by processing security events through a set of configurable rules.

## What it does

- **Collects Events**: It provides an API endpoint where your applications can send JSON-formatted security events.
- **Analyzes behavior**: A rule engine evaluates these events. It can look at single events (stateless) or track patterns over time (stateful), such as "5 failed logins in 5 minutes".
- **Generates Alerts**: When a rule matches, the system creates a persistent alert for administrators to review.
- **Built-in Security**: Event ingestion is secured with an API key, while administrative actions (managing rules or viewing alerts) are protected by a username and password.
- **Easy setup**: It uses an H2 in-memory database, so you don't need to configure an external database to get started.

## Tech Stack

The project is built with modern Java standards:
- **Java 17 or 21**
- **Spring Boot 3.3**
- **Spring Data JPA & Hibernate**
- **Spring Security**
- **H2 In-Memory Database**

## Getting Started

### What you need
- JDK 17 or later.
- Maven (the `mvnw` wrapper is included in the project).

### How to run
You can start the application directly with the Maven wrapper:

```bash
./mvnw spring-boot:run
```

Once started, the application will be running at `http://localhost:8080`.

### Viewing the Database
Since the application uses an in-memory database, you can explore its state directly through the H2 console:
- **Console Link**: [http://localhost:8080/h2-console](http://localhost:8080/h2-console)
- **JDBC URL**: `jdbc:h2:mem:appsecdb`
- **Username**: `sa`
- **Password**: *(leave empty)*

## Using the API

The easiest way to explore the API is through the Swagger UI:  
[http://localhost:8080/swagger-ui/index.html](http://localhost:8080/swagger-ui/index.html)

### Sending a Security Event
To send an event, include the `X-API-KEY` header with the value `appsec-secret-key`.

Example using curl:
```bash
curl -X POST http://localhost:8080/api/events \
  -H "Content-Type: application/json" \
  -H "X-API-KEY: appsec-secret-key" \
  -d '{
    "eventType": "LOGIN_FAILED",
    "timestamp": "2023-10-27T10:00:00Z",
    "principal": {"id": "user123", "type": "USER"},
    "source": {"ip": "192.168.1.100"},
    "action": "LOGIN",
    "metadata": {"risk_score": 80}
  }'
```

### Checking for Alerts (Admin)
Viewing alerts and managing rules requires administrative access. Use the default credentials:
- **Username**: `admin`
- **Password**: `admin123`

```bash
curl -u admin:admin123 http://localhost:8080/api/alerts
```

## How it's organized

The project is structured according to core responsibilities:
```
com.appsec.engine
├── config       # Setup and initial data loading
├── core
│   ├── alert    # Alert entities and storage
│   ├── engine   # The core logic for rule processing
│   ├── event    # Event definitions and data handling
│   └── rule     # Rule definitions and management
├── security     # Security filters and configuration
└── web          # HTTP controllers and error handling
```

## Ready-to-use Rules

The engine starts with several rules pre-configured to help you understand how it works:
1. **Brute Force Detection**: Triggers a HIGH alert if there are more than 5 `LOGIN_FAILED` events from the same IP within 5 minutes.
2. **Authorization Probing**: Triggers a MEDIUM alert if a user is denied authorization more than 10 times in one minute.
3. **Rapid Login Success**: Detects potential account takeover or automated crawling by flagging 15+ successful logins from the same user in 2 minutes.
4. **Multiple Failed Access Attempts**: Flags 20+ failed privileged actions from the same IP within 10 minutes.

Try sending a series of events through the API to see these rules in action!

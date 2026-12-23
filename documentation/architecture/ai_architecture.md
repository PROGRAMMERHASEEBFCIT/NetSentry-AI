# NetSentry AI — Hybrid Intelligence Architecture

**Version:** 1.0.0-rc1<br>
**Author:** Haseeb Sadiq

## 1. Intelligence Architecture Overview

NetSentry AI implements a hybrid intelligence architecture
that combines deterministic factual processing with locally
hosted generative artificial intelligence.

The architecture is designed to improve factual reliability,
reduce unnecessary inference and preserve local data processing.

```mermaid
flowchart TD

    USER["User Question"]
    WORKER["AI Background Worker"]
    INPUT{"Valid Question?"}

    USER --> WORKER
    WORKER --> INPUT

    INPUT -->|No| ERROR["Return Error"]
    INPUT -->|Yes| CONTEXT["Available Intelligence Context"]

    subgraph DATA["Local Intelligence Sources"]
        JSON["Current JSON Security Report"]
        DB["SQLite Monitoring History"]
        HISTORY["Historical Analyzer"]
    end

    DB --> HISTORY
    JSON --> CONTEXT
    HISTORY --> CONTEXT

    CONTEXT --> HISTORICAL{"Supported Historical Question?"}

    HISTORICAL -->|Yes| HFACT["Historical Factual Engine"]
    HISTORICAL -->|No| CURRENT{"Supported Current Network Question?"}

    CURRENT -->|Yes| FACT["Deterministic Factual Engine"]
    CURRENT -->|No| SERVICE{"Local AI Available?"}

    SERVICE -->|No| OFFLINE["Return AI Availability Error"]
    SERVICE -->|Yes| ROUTER{"Supported General Question?"}

    ROUTER -->|Yes| GENERAL["Optimized General Prompt"]
    ROUTER -->|No| EVIDENCE["Evidence-Grounded Prompt"]

    GENERAL --> CLIENT["Local AI Client"]
    EVIDENCE --> CLIENT

    CLIENT --> OLLAMA["Ollama Loopback API"]
    OLLAMA --> MODEL["Qwen 2.5 3B"]

    MODEL --> VALIDATOR["Rule-Based Response Validator"]

    VALIDATOR --> ACCEPT{"Validation Passed?"}

    ACCEPT -->|Yes| RESPONSE["Local AI Response"]
    ACCEPT -->|No| FALLBACK["Verified Factual Fallback"]

    HFACT --> OUTPUT["Display Answer and Response Metadata"]
    FACT --> OUTPUT
    RESPONSE --> OUTPUT
    FALLBACK --> OUTPUT

    OUTPUT --> GUI["AI Assistant Interface"]

    classDef input fill:#0F172A,stroke:#38BDF8,color:#FFFFFF
    classDef data fill:#14532D,stroke:#4ADE80,color:#FFFFFF
    classDef decision fill:#78350F,stroke:#FBBF24,color:#FFFFFF
    classDef factual fill:#1E3A8A,stroke:#60A5FA,color:#FFFFFF
    classDef ai fill:#581C87,stroke:#C084FC,color:#FFFFFF
    classDef error fill:#7F1D1D,stroke:#F87171,color:#FFFFFF

    class USER,WORKER,OUTPUT,GUI input
    class JSON,DB,HISTORY,CONTEXT data
    class INPUT,HISTORICAL,CURRENT,SERVICE,ROUTER,ACCEPT decision
    class HFACT,FACT,FALLBACK factual
    class GENERAL,EVIDENCE,CLIENT,OLLAMA,MODEL,VALIDATOR,RESPONSE ai
    class ERROR,OFFLINE error
```

## 2. Intelligence Processing Layers

| Layer                        | Responsibility                                                |
| ---------------------------- | ------------------------------------------------------------- |
| Intelligence Context         | Load available current and historical network information     |
| Historical Factual Engine    | Answer supported historical questions                         |
| Deterministic Factual Engine | Answer supported current network questions                    |
| Prompt Router                | Select an appropriate prompt strategy                         |
| Local AI Client              | Communicate with the local inference service                  |
| Generative Model             | Produce natural-language explanations                         |
| Response Validator           | Check selected unsupported claims                             |
| Factual Fallback             | Return verified information when validation rejects an answer |
| Presentation                 | Display answers, response sources and available metadata      |

## 3. Deterministic Intelligence

The deterministic engine answers supported questions directly
from structured network statistics.

Examples include:

- Total captured packets
- Total captured traffic
- Dominant network protocol
- Number of detected alerts
- ICMP statistics
- DNS query statistics
- Configured detection thresholds
- Network security summaries

Supported factual questions do not require language model
inference.

### Advantages

- Low response latency
- Reduced computational overhead
- Direct use of observed statistics
- Reduced risk of numerical hallucination
- Availability without a running language model

When required monitoring data is unavailable, the engine
returns an appropriate explanation rather than inventing
network observations.

## 4. Historical Intelligence

The historical intelligence engine uses monitoring sessions
stored in the local SQLite database.

Supported historical analysis includes:

- Number of recorded monitoring sessions
- Unique and repeated capture identification
- Average packet and traffic statistics
- Latest and previous session comparisons
- Protocol distribution changes
- Historical data consistency checks

Historical comparisons are based on stored observations.

They do not establish long-term trends, attack attribution
or normalized traffic rates.

## 5. Local Generative Intelligence

NetSentry AI integrates a locally hosted language model
through Ollama.

| Configuration             | Value                  |
| ------------------------- | ---------------------- |
| Inference Platform        | Ollama                 |
| Language Model            | qwen2.5:3b             |
| API Endpoint              | http://127.0.0.1:11434 |
| Context Window            | 4096 tokens            |
| Maximum Generated Tokens  | 384                    |
| Temperature               | 0.2                    |
| Model Keep-Alive          | 10 minutes             |
| Tested Inference Hardware | CPU                    |

Generative intelligence provides cybersecurity explanations
and assistance for questions that are not handled by the
supported factual engines.

No paid cloud AI API is required.

## 6. Intelligent Prompt Routing

The application uses different prompt strategies depending
on the question.

```mermaid
flowchart LR

    Q["User Question"] --> R{"Question Category"}

    R -->|Supported factual| F["Direct Factual Answer"]
    R -->|Supported general definition| G["Compact Educational Prompt"]
    R -->|Network-specific or other| E["Evidence-Grounded Prompt"]

    G --> AI["Local Language Model"]
    E --> AI

    AI --> V["Response Validation"]
    V --> O["Final Response"]
    F --> O
```

### General Educational Prompts

Supported general cybersecurity questions use compact
prompts without unnecessary monitoring context.

Examples include:

- What is a firewall?
- What is DNS?
- What is TCP?
- What is encryption?
- What is phishing?

### Evidence-Grounded Prompts

Network-specific questions can include selected current
network statistics, historical observations, detection
configuration and security findings.

The prompt instructs the model to distinguish observed
evidence from possible explanations.

## 7. AI Performance Optimization

An optimized prompt-routing mechanism was introduced to
reduce unnecessary context for supported general questions.

| Metric                  |           Before |          After |
| ----------------------- | ---------------: | -------------: |
| Firewall Prompt Length  | 6,046 characters | 390 characters |
| Observed Response Time  |    40.25 seconds |   2.73 seconds |
| Prompt Length Reduction |                - |         93.55% |

The optimized response-time measurement used a warm model.

The observed improvement also reflects differences in model
loading and generated response length. It is not a controlled
measurement of prompt optimization alone.

## 8. Response Validation

Generated responses undergo rule-based checks designed to
identify selected unsupported claims.

Validation includes checks for:

- Incorrect packet counts
- Incorrect selected protocol statistics
- Incorrect DNS query counts
- Incorrect security alert counts
- Unsupported attack conclusions
- Unsupported network safety guarantees
- Selected historical ICMP interpretation errors
- Incomplete generated responses

The validator does not provide comprehensive semantic
verification of every AI-generated statement.

## 9. Factual Fallback Mechanism

When a generated response fails validation, the application
can return verified factual information instead.

```mermaid
flowchart TD

    AI["Generated AI Response"] --> V["Validate Response"]
    V --> D{"Validation Result"}

    D -->|Accepted| A["Display AI Response"]
    D -->|Rejected| F["Construct Factual Fallback"]

    F --> E["Use Available Verified Statistics"]
    E --> O["Display Fallback Response"]
```

The fallback mechanism reduces reliance on unsupported
generated conclusions.

A fallback may not fully answer the original question,
particularly when the question requires information that
is not available in the monitoring context.

## 10. Local AI Service Management

The application includes an automated local AI service manager.

```mermaid
flowchart TD

    START["Application Launcher"] --> CHECK{"Ollama Running?"}

    CHECK -->|Yes| REUSE["Reuse Existing Service"]
    CHECK -->|No| INSTALL{"Ollama Installed?"}

    INSTALL -->|No| LIMITED["Continue with Limited AI Features"]
    INSTALL -->|Yes| LAUNCH["Start Local Ollama Service"]

    LAUNCH --> READY{"Service Ready?"}

    READY -->|No| LIMITED
    READY -->|Yes| MODEL{"Required Model Available?"}

    REUSE --> MODEL

    MODEL -->|No| LIMITED
    MODEL -->|Yes| FULL["Generative AI Available"]

    FULL --> GUI["Launch Desktop Application"]
    LIMITED --> GUI
```

The service manager does not automatically download the model.

A missing AI service does not prevent supported deterministic
intelligence or core network monitoring from operating.

## 11. Source Code Mapping

| Component                       | Source File                            |
| ------------------------------- | -------------------------------------- |
| Interactive Intelligence        | ai_engine/interactive_assistant.py     |
| Factual Intelligence            | ai_engine/factual_engine.py            |
| Historical Factual Intelligence | ai_engine/historical_factual_engine.py |
| Prompt Construction             | ai_engine/prompt_builder.py            |
| Local AI Communication          | ai_engine/ai_client.py                 |
| Response Validation             | ai_engine/response_validator.py        |
| AI Service Management           | ai_engine/ai_service_manager.py        |
| Historical Analysis             | database/history_analyzer.py           |
| AI Background Worker            | frontend/workers/ai_worker.py          |
| AI Assistant Interface          | frontend/pages/ai_assistant.py         |

## 12. Intelligence Validation Results

| Test Suite                         | Passed |
| ---------------------------------- | -----: |
| Factual Intelligence               |  23/23 |
| Response Validation                |  16/16 |
| Historical Intelligence            |  24/24 |
| Total AI-Related Regression Checks |  63/63 |

These 63 checks form part of the complete 132-check
application regression suite.

### Fresh Installation Measurements

| Question                          | Response Source | Observed Time |
| --------------------------------- | --------------- | ------------: |
| Packet count without capture data | Deterministic   |      0.229 ms |
| Network safety without evidence   | Deterministic   |      0.022 ms |
| Firewall definition               | Local AI        |  9.61 seconds |

These measurements were observed on the development
computer and are not guaranteed performance figures.

## 13. Privacy Architecture

- AI communication uses a local loopback endpoint.
- Selected structured statistics are used as intelligence context.
- Raw packet captures are not directly submitted as model prompts.
- Historical monitoring records remain in local storage.
- No paid external AI API is required.
- Private runtime data is excluded from release archives.

The privacy configuration of an independently running
Ollama service must be verified separately.

## 14. Current Intelligence Limitations

- Language model responses may contain inaccuracies.
- Rule-based validation cannot detect every hallucination.
- Deterministic processing supports a limited question set.
- Historical records do not establish long-term trends.
- The assistant does not maintain full conversational memory.
- AI inference speed depends on available hardware.
- Generative intelligence requires an available local model.
- The application does not implement autonomous incident response.
- Machine learning-based network anomaly detection is not implemented.

## 15. Intelligence Development Roadmap

Potential future improvements include:

- Automated AI security briefings
- Expanded factual question coverage
- Conversational intelligence
- Improved evidence validation
- Retrieval-augmented generation
- Machine learning-based anomaly detection
- Threat intelligence correlation
- Explainable security findings
- Automated incident timeline construction

These capabilities are proposed future enhancements.

## 16. Architecture Status

The hybrid intelligence architecture has been implemented
and tested in NetSentry AI version 1.0.0-rc1.

The architecture combines deterministic processing,
historical analysis, local generative inference and
rule-based validation.

It is designed to assist human security analysis rather
than replace professional cybersecurity judgment.

The diagrams represent logical component relationships
rather than exact function-level execution traces.

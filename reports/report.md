# Vulnerability Report

Generated findings: 6

## Findings (raw)

### 1. cppcheck - virtualDestructor

```json
{
  "tool": "cppcheck",
  "file": "/mnt/c/NIRS2/test_cases/CWE15_External_Control_of_System_or_Configuration_Setting/CWE15_External_Control_of_System_or_Configuration_Setting__w32_82.h",
  "line": 21,
  "severity": "error",
  "id": "virtualDestructor",
  "message": "Class 'CWE15_External_Control_of_System_or_Configuration_Setting__w32_82_base' which is inherited by class 'CWE15_External_Control_of_System_or_Configuration_Setting__w32_82_bad' does not have a virtual destructor."
}
```

### 2. cppcheck - virtualDestructor

```json
{
  "tool": "cppcheck",
  "file": "/mnt/c/NIRS2/test_cases/CWE15_External_Control_of_System_or_Configuration_Setting/CWE15_External_Control_of_System_or_Configuration_Setting__w32_82.h",
  "line": 21,
  "severity": "error",
  "id": "virtualDestructor",
  "message": "Class 'CWE15_External_Control_of_System_or_Configuration_Setting__w32_82_base' which is inherited by class 'CWE15_External_Control_of_System_or_Configuration_Setting__w32_82_goodG2B' does not have a virtual destructor."
}
```

### 3. cppcheck - doubleFree

```json
{
  "tool": "cppcheck",
  "file": "/mnt/c/NIRS2/test_cases/CWE415_Double_Free/CWE415_Double_Free__malloc_free_char_01.c",
  "line": 34,
  "severity": "error",
  "id": "doubleFree",
  "message": "Memory pointed to by 'data' is freed twice."
}
```

### 4. cppcheck - doubleFree

```json
{
  "tool": "cppcheck",
  "file": "/mnt/c/NIRS2/test_cases/CWE415_Double_Free/CWE415_Double_Free__malloc_free_char_02.c",
  "line": 39,
  "severity": "error",
  "id": "doubleFree",
  "message": "Memory pointed to by 'data' is freed twice."
}
```

### 5. cppcheck - doubleFree

```json
{
  "tool": "cppcheck",
  "file": "/mnt/c/NIRS2/test_cases/CWE415_Double_Free/CWE415_Double_Free__malloc_free_char_03.c",
  "line": 39,
  "severity": "error",
  "id": "doubleFree",
  "message": "Memory pointed to by 'data' is freed twice."
}
```

### 6. cppcheck - doubleFree

```json
{
  "tool": "cppcheck",
  "file": "/mnt/c/NIRS2/test_cases/CWE415_Double_Free/CWE415_Double_Free__malloc_free_char_04.c",
  "line": 45,
  "severity": "error",
  "id": "doubleFree",
  "message": "Memory pointed to by 'data' is freed twice."
}
```

## LLM Summary and Recommendations

Local summary (no LLM):
 - cppcheck: 6 findings
Top 10 findings (raw):
{"tool": "cppcheck", "file": "/mnt/c/NIRS2/test_cases/CWE15_External_Control_of_System_or_Configuration_Setting/CWE15_External_Control_of_System_or_Configuration_Setting__w32_82.h", "line": 21, "severity": "error", "id": "virtualDestructor", "message": "Class 'CWE15_External_Control_of_System_or_Configuration_Setting__w32_82_base' which is inherited by class 'CWE15_External_Control_of_System_or_Configuration_Setting__w32_82_bad' does not have a virtual destructor."}
{"tool": "cppcheck", "file": "/mnt/c/NIRS2/test_cases/CWE15_External_Control_of_System_or_Configuration_Setting/CWE15_External_Control_of_System_or_Configuration_Setting__w32_82.h", "line": 21, "severity": "error", "id": "virtualDestructor", "message": "Class 'CWE15_External_Control_of_System_or_Configuration_Setting__w32_82_base' which is inherited by class 'CWE15_External_Control_of_System_or_Configuration_Setting__w32_82_goodG2B' does not have a virtual destructor."}
{"tool": "cppcheck", "file": "/mnt/c/NIRS2/test_cases/CWE415_Double_Free/CWE415_Double_Free__malloc_free_char_01.c", "line": 34, "severity": "error", "id": "doubleFree", "message": "Memory pointed to by 'data' is freed twice."}
{"tool": "cppcheck", "file": "/mnt/c/NIRS2/test_cases/CWE415_Double_Free/CWE415_Double_Free__malloc_free_char_02.c", "line": 39, "severity": "error", "id": "doubleFree", "message": "Memory pointed to by 'data' is freed twice."}
{"tool": "cppcheck", "file": "/mnt/c/NIRS2/test_cases/CWE415_Double_Free/CWE415_Double_Free__malloc_free_char_03.c", "line": 39, "severity": "error", "id": "doubleFree", "message": "Memory pointed to by 'data' is freed twice."}
{"tool": "cppcheck", "file": "/mnt/c/NIRS2/test_cases/CWE415_Double_Free/CWE415_Double_Free__malloc_free_char_04.c", "line": 45, "severity": "error", "id": "doubleFree", "message": "Memory pointed to by 'data' is freed twice."}
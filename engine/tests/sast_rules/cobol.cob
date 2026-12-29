      * Original test sample for the COBOL rules.
       IDENTIFICATION DIVISION.
       PROGRAM-ID. SAMPLE.
       ENVIRONMENT DIVISION.
       CONFIGURATION SECTION.
      * // ruleid: ratflea.cobol.debugging-mode-on
       SOURCE-COMPUTER. IBM-Z WITH DEBUGGING MODE.
       INPUT-OUTPUT SECTION.
       FILE-CONTROL.
      * // ruleid: ratflea.cobol.file-name-from-data-item
           SELECT OUT-FILE ASSIGN TO DYNAMIC WS-NAME.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
      * // ruleid: ratflea.cobol.credential-in-source
       01 DB-PASSWORD       PIC X(12) VALUE "Sup3rSecret".
       01 DB-USER           PIC X(8)  VALUE "APPUSER".
       01 WS-CMD            PIC X(80).
       01 WS-PGM            PIC X(8).
       01 WS-OUT            PIC X(20).
       PROCEDURE DIVISION.
      * // ruleid: ratflea.cobol.operating-system-command
           CALL "SYSTEM" USING WS-CMD.
      * // ok: ratflea.cobol.operating-system-command
           CALL "AUDITLOG" USING WS-CMD.
      * *> CALL "SYSTEM" USING WS-CMD.
      * // ruleid: ratflea.cobol.dynamic-sql-from-field
           EXEC SQL EXECUTE IMMEDIATE :WS-CMD END-EXEC.
      * // ok: ratflea.cobol.dynamic-sql-from-field
           EXEC SQL SELECT NAME INTO :WS-OUT FROM T END-EXEC.
      * // ruleid: ratflea.cobol.call-by-data-name
           CALL WS-PGM USING WS-CMD.
      * // ruleid: ratflea.cobol.string-without-overflow-check
           STRING DB-USER DELIMITED BY SIZE
                  WS-CMD  DELIMITED BY SPACE
                  INTO WS-OUT.
      * // ok: ratflea.cobol.string-without-overflow-check
           STRING DB-USER DELIMITED BY SIZE
                  INTO WS-OUT
                  ON OVERFLOW PERFORM FAIL-ROUTINE
           END-STRING.
      * // ruleid: ratflea.cobol.arithmetic-without-size-error
           COMPUTE WS-AMT = WS-A * WS-B.
      * // ok: ratflea.cobol.arithmetic-without-size-error
           COMPUTE WS-AMT = WS-A * WS-B
                 ON SIZE ERROR PERFORM FAIL-ROUTINE
           END-COMPUTE.
      * // ruleid: ratflea.cobol.cics-call-without-response-check
           EXEC CICS READ FILE('CUST') INTO(WS-REC) RIDFLD(WS-KEY)
           END-EXEC.
      * // ok: ratflea.cobol.cics-call-without-response-check
           EXEC CICS READ FILE('CUST') INTO(WS-REC) RIDFLD(WS-KEY)
                RESP(WS-RESP) END-EXEC.
      * // ruleid: ratflea.cobol.sensitive-field-displayed
           DISPLAY "PWD IS " DB-PASSWORD.
           STOP RUN.

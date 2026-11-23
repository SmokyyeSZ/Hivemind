"""
========================================================================================
HIVEMIND — CURADOR INTERATIVO DO DATASET DE TREINAMENTO DO META-CÓRTEX
Arquivo: scripts/curador_dataset.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

EXECUÇÃO:
  python scripts/curador_dataset.py [--db hivemind.db]
========================================================================================
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys

DIR_SCRIPT = os.path.abspath(os.path.dirname(__file__))
if os.path.basename(DIR_SCRIPT) == "scripts":
    RAIZ_PROJETO = os.path.abspath(os.path.join(DIR_SCRIPT, ".."))
else:
    RAIZ_PROJETO = DIR_SCRIPT

if RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, RAIZ_PROJETO)

from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.training_pipeline import TrainingPipeline


def formatar_json_seguro(dados_raw: str) -> str:
    """Formata string JSON com indentação para visualização limpa no terminal."""
    try:
        obj = json.loads(dados_raw)
        return json.dumps(obj, indent=2, ensure_ascii=False)
    except Exception:
        return dados_raw


def exibir_estatisticas(pipeline: TrainingPipeline) -> None:
    """Imprime o panorama atual do dataset no terminal."""
    stats = pipeline.estatisticas()
    print("\n" + "=" * 65)
    print("  PANORAMA DO DATASET DE TREINAMENTO (SQLite)")
    print("=" * 65)
    print(f"  • Total de Registros Acumulados : {stats['total']}")
    print(f"  • Aprovados para Fine-Tuning   : {stats['aprovados']}")
    print(f"  • Rejeitados / Falhas          : {stats['rejeitados']}")
    print(f"  • Pendentes de Avaliação       : {stats['pendentes']}")
    if stats["por_tipo_chamada"]:
        print("  • Distribuição por Tipo de Chamada:")
        for tipo, count in stats["por_tipo_chamada"].items():
            print(f"      - {tipo:<20}: {count} exemplos")
    print("=" * 65 + "\n")


def menu_exportacao(pipeline: TrainingPipeline) -> None:
    """Guia a exportação do dataset curado."""
    print("\n--- EXPORTAÇÃO DE DATASET ---")
    print("1. JSONL genérico (prompt / completion)")
    print("2. Alpaca (instruction / input / output)")
    print("3. ChatML (Qwen / Llama conversational format)")
    print("0. Cancelar")
    escolha = input("Escolha o formato [1-3]: ").strip()

    mapa_formatos = {"1": "jsonl", "2": "alpaca", "3": "chatml"}
    if escolha not in mapa_formatos:
        print("[*] Exportação cancelada.")
        return

    formato = mapa_formatos[escolha]
    nome_padrao = f"dataset_mothermind_{formato}.{'json' if formato == 'alpaca' else 'jsonl'}"
    caminho = input(f"Caminho do arquivo de saída (default: {nome_padrao}): ").strip() or nome_padrao

    apenas_aprovados = input("Exportar apenas interações aprovadas? (S/n): ").strip().lower() != "n"
    total = pipeline.exportar_dataset(caminho, apenas_aprovados=apenas_aprovados, formato=formato)
    print(f"[+] Sucesso! {total} exemplos exportados para: {caminho}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Curador Interativo de Dataset do Meta-Córtex HIVEMIND")
    parser.add_argument("--db", default="hivemind.db", help="Caminho do banco SQLite (default: hivemind.db)")
    args = parser.parse_args()

    db_path = os.path.abspath(args.db)
    if args.db == "hivemind.db" and not os.path.isfile(db_path):
        candidato = os.path.join(RAIZ_PROJETO, "hivemind.db")
        if os.path.isfile(candidato):
            db_path = candidato
    if not os.path.isfile(db_path):
        print(f"[-] Banco SQLite não encontrado em: {db_path}")
        sys.exit(1)

    gw = GerenciadorSQLiteWAL(db_path)
    try:
        conn = gw.conexao
        pipeline = TrainingPipeline(conn, db_lock=gw.lock, db_gateway=gw)

        print("=" * 68)
        print("  HIVEMIND — CURADORIA DE DADOS DE TREINAMENTO DO META-CÓRTEX")
        print(f"  Banco de Persistência: {os.path.basename(db_path)}")
        print("=" * 68)

        exibir_estatisticas(pipeline)

        pendentes = gw.executar_leitura(
            lambda c_ro: c_ro.execute(
                """
                SELECT id, timestamp, tipo_chamada, contexto_json, resposta_json, confianca
                FROM dataset_treinamento
                WHERE aprovado = 0
                ORDER BY id ASC
                """
            ).fetchall()
        )

        if not pendentes:
            print("[*] Não há interações pendentes de avaliação humana no momento.")
            resp = input("Deseja exportar o dataset aprovado existente? (s/N): ").strip().lower()
            if resp == "s":
                menu_exportacao(pipeline)
            return

        total_pendentes = len(pendentes)
        print(f"[*] Carregadas {total_pendentes} interações pendentes para revisão humana.\n")

        for i, item in enumerate(pendentes, 1):
            id_reg, ts, tipo, ctx_raw, resp_raw, conf = item

            print(f"\n[{i}/{total_pendentes}] REGISTRO ID: {id_reg} | TIPO: {tipo} | DATA: {ts} | CONFIANÇA: {conf:.2f}")
            print("-" * 68)
            print(">> CONTEXTO ENVIADO (INPUT):")
            print(formatar_json_seguro(ctx_raw))
            print("\n>> DELIBERAÇÃO DA MOTHERMIND (OUTPUT):")
            print(formatar_json_seguro(resp_raw))
            print("-" * 68)

            while True:
                op = input("Ação: [A]provar | [R]ejeitar | [P]ular | [E]xportar e Sair | [S]air: ").strip().lower()
                if op == "a":
                    nota = input("Anotação opcional (Enter para pular): ").strip()
                    pipeline.aprovar_interacao(id_reg, anotacao=nota)
                    break
                elif op == "r":
                    nota = input("Motivo da rejeição (opcional): ").strip()
                    pipeline.rejeitar_interacao(id_reg, anotacao=nota)
                    break
                elif op == "p":
                    print("[*] Registro ignorado para avaliação posterior.")
                    break
                elif op == "e":
                    menu_exportacao(pipeline)
                    exibir_estatisticas(pipeline)
                    return
                elif op == "s":
                    print("[*] Encerrando sessão de curadoria.")
                    exibir_estatisticas(pipeline)
                    return
                else:
                    print("Opção inválida. Digite A, R, P, E ou S.")

        print("\n[*] Todos os registros da fila atual foram processados!")
        exibir_estatisticas(pipeline)

        resp = input("Deseja exportar o dataset aprovado agora? (S/n): ").strip().lower()
        if resp != "n":
            menu_exportacao(pipeline)
    finally:
        gw.fechar()


if __name__ == "__main__":
    main()

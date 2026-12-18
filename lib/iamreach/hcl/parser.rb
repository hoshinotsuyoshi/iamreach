# frozen_string_literal: true

module Iamreach
  module HCL
    class ParseError < StandardError; end

    # AST
    Body = Data.define(:items)                       # [Attr | Block]
    Attr = Data.define(:name, :expr, :line)
    Block = Data.define(:type, :labels, :body, :line)
    Lit = Data.define(:value)                         # string / number / bool / nil
    Template = Data.define(:parts)                    # [String | Interp | IfDir | ForDir]
    Interp = Data.define(:expr)
    IfDir = Data.define(:cond, :then_parts, :else_parts)
    ForDir = Data.define(:key, :val, :coll, :parts)
    Tuple = Data.define(:items)
    Obj = Data.define(:pairs)                         # [[key_expr, value_expr]]
    Var = Data.define(:name)                          # root of a traversal
    GetAttr = Data.define(:obj, :name)
    Index = Data.define(:obj, :key)
    Splat = Data.define(:obj, :rest)                  # rest: a lambda-like AST applied to each element (uses SplatItem)
    SplatItem = Data.define                           # the element inside a splat
    Call = Data.define(:name, :args, :expand)
    Cond = Data.define(:cond, :a, :b)
    BinOp = Data.define(:op, :a, :b)
    UnOp = Data.define(:op, :a)
    ForExpr = Data.define(:key, :val, :coll, :kexpr, :vexpr, :cond, :group, :object)

    # A hand-written parser for the HCL native syntax (the subset Terraform files use).
    class Parser
      def self.parse(src, file = "(hcl)") = new(src, file).parse_file

      def initialize(src, file)
        @s = src
        @i = 0
        @file = file
        @depth = 0
      end

      def parse_file
        body = parse_body(top: true)
        skip_space(true)
        error("unexpected #{@s[@i].inspect}") unless eof?
        body
      end

      private

      def eof? = @i >= @s.size
      def peek(n = 0) = @s[@i + n]
      def line = @s[0, @i].count("\n") + 1
      def error(msg) = raise(ParseError, "#{@file}:#{line}: #{msg}")

      def skip_comment
        if @s[@i] == "#" || @s[@i, 2] == "//"
          @i += 1 while !eof? && @s[@i] != "\n"
          true
        elsif @s[@i, 2] == "/*"
          j = @s.index("*/", @i + 2) or error("unterminated comment")
          @i = j + 2
          true
        else
          false
        end
      end

      # newlines: whether newlines count as space here
      def skip_space(newlines = @depth.positive?)
        loop do
          c = @s[@i]
          if c == " " || c == "\t" || c == "\r" || (newlines && c == "\n")
            @i += 1
          elsif !skip_comment
            break
          end
        end
      end

      def accept(tok)
        skip_space
        return false unless @s[@i, tok.size] == tok

        @i += tok.size
        true
      end

      def expect(tok)
        accept(tok) or error("expected #{tok.inspect}, got #{@s[@i, 10].inspect}")
      end

      def ident?
        skip_space
        @s[@i]&.match?(/[A-Za-z_]/)
      end

      def ident
        skip_space
        m = @s[@i..].match(/\A[A-Za-z_][A-Za-z0-9_-]*/) or error("expected an identifier, got #{@s[@i, 10].inspect}")
        @i += m[0].size
        m[0]
      end

      def end_of_line
        skip_space(false)
        return if eof?
        return @i += 1 if @s[@i] == "\n"
        return if @s[@i] == "}"

        error("expected a newline, got #{@s[@i, 10].inspect}")
      end

      def parse_body(top: false)
        items = []
        saved = @depth
        @depth = 0
        loop do
          skip_space(true)
          break if eof? || @s[@i] == "}"

          ln = line
          name = ident
          skip_space(false)
          if @s[@i] == "=" && @s[@i + 1] != "="
            @i += 1
            items << Attr.new(name, parse_expr, ln)
            end_of_line
          else
            labels = []
            loop do
              skip_space(false)
              if @s[@i] == '"'
                labels << string_literal
              elsif @s[@i]&.match?(/[A-Za-z_]/)
                labels << ident
              else
                break
              end
            end
            expect("{")
            inner = parse_body
            skip_space(true)
            expect("}")
            items << Block.new(name, labels, inner, ln)
            end_of_line
          end
        end
        error("unexpected end of block") if top && !eof?
        @depth = saved
        Body.new(items)
      end

      def string_literal
        t = parse_template_string
        error("a label must be a plain string") unless t.parts.all?(String)
        t.parts.join
      end

      # --- expressions -------------------------------------------------------------------

      def parse_expr
        c = parse_binary(0)
        if accept("?")
          a = parse_expr
          expect(":")
          b = parse_expr
          return Cond.new(c, a, b)
        end
        c
      end

      LEVELS = [%w[||], %w[&&], %w[== !=], %w[<= >= < >], %w[+ -], %w[* / %]].freeze

      def parse_binary(level)
        return parse_unary if level == LEVELS.size

        a = parse_binary(level + 1)
        loop do
          skip_space
          op = LEVELS[level].find { @s[@i, it.size] == it && !(it == "<" && @s[@i, 2] == "<<") }
          break unless op
          break if op == "*" && @s[@i + 1] == "]"

          @i += op.size
          a = BinOp.new(op, a, parse_binary(level + 1))
        end
        a
      end

      def parse_unary
        skip_space
        if @s[@i] == "!" && @s[@i + 1] != "="
          @i += 1
          return UnOp.new("!", parse_unary)
        end
        if @s[@i] == "-"
          @i += 1
          return UnOp.new("-", parse_unary)
        end
        parse_postfix(parse_primary)
      end

      def parse_postfix(e)
        loop do
          skip_space
          if @s[@i, 2] == ".*"
            @i += 2
            e = Splat.new(e, parse_splat_rest(legacy: true))
          elsif @s[@i] == "." && @s[@i + 1]&.match?(/[A-Za-z_]/)
            @i += 1
            e = GetAttr.new(e, ident)
          elsif @s[@i] == "." && @s[@i + 1]&.match?(/\d/)
            @i += 1
            m = @s[@i..].match(/\A\d+/)
            @i += m[0].size
            e = Index.new(e, Lit.new(m[0].to_i))
          elsif @s[@i] == "["
            if @s[@i..].match?(/\A\[\s*\*\s*\]/)
              @i = @s.index("]", @i) + 1
              e = Splat.new(e, parse_splat_rest(legacy: false))
            else
              @i += 1
              @depth += 1
              k = parse_expr
              expect("]")
              @depth -= 1
              e = Index.new(e, k)
            end
          else
            break
          end
        end
        e
      end

      # The traversal after [*]: attribute and index steps applied to each element.
      def parse_splat_rest(legacy:)
        e = SplatItem.new
        loop do
          skip_space
          if @s[@i] == "." && @s[@i + 1]&.match?(/[A-Za-z_]/)
            @i += 1
            e = GetAttr.new(e, ident)
          elsif !legacy && @s[@i] == "[" && !@s[@i..].match?(/\A\[\s*\*/)
            @i += 1
            @depth += 1
            k = parse_expr
            expect("]")
            @depth -= 1
            e = Index.new(e, k)
          else
            break
          end
        end
        e
      end

      def parse_primary
        skip_space
        c = @s[@i]
        error("unexpected end of input") if c.nil?
        case c
        when '"' then simplify(parse_template_string)
        when "<" then (@s[@i, 2] == "<<" ? simplify(parse_heredoc) : error("unexpected '<'"))
        when "("
          @i += 1
          @depth += 1
          e = parse_expr
          expect(")")
          @depth -= 1
          e
        when "[" then parse_tuple
        when "{" then parse_object
        when /\d/
          m = @s[@i..].match(/\A\d+(\.\d+)?([eE][+-]?\d+)?/)
          @i += m[0].size
          Lit.new(m[1] || m[2] ? m[0].to_f : m[0].to_i)
        when /[A-Za-z_]/
          name = ident
          case name
          when "true" then Lit.new(true)
          when "false" then Lit.new(false)
          when "null" then Lit.new(nil)
          else
            skip_space(false)
            if @s[@i] == "("
              parse_call(name)
            elsif @s[@i, 2] == "::"
              # provider-defined function namespace: provider::name::fn(...)
              @i += 2
              rest = ident
              @i += 2 while @s[@i, 2] == "::" && (rest += "::#{ident}")
              parse_call("#{name}::#{rest}")
            else
              Var.new(name)
            end
          end
        else error("unexpected #{c.inspect}")
        end
      end

      def simplify(t) = t.parts.all?(String) ? Lit.new(t.parts.join) : t

      def parse_call(name)
        expect("(")
        @depth += 1
        args = []
        expand = false
        skip_space
        until accept(")")
          args << parse_expr
          if accept("...")
            expand = true
          end
          accept(",")
          skip_space
        end
        @depth -= 1
        Call.new(name, args, expand)
      end

      def for_head
        a = ident
        b = accept(",") ? ident : nil
        expect_kw("in")
        coll = parse_expr
        expect(":")
        b ? [a, b, coll] : [nil, a, coll]
      end

      def expect_kw(kw)
        skip_space
        @s[@i..].match?(/\A#{kw}\b/) or error("expected #{kw}")
        @i += kw.size
      end

      def kw?(kw)
        skip_space
        @s[@i..].match?(/\A#{kw}\b/)
      end

      def parse_tuple
        @i += 1
        @depth += 1
        if kw?("for")
          expect_kw("for")
          k, v, coll = for_head
          ve = parse_expr
          cond = kw?("if") ? (expect_kw("if") && parse_expr) : nil
          expect("]")
          @depth -= 1
          return ForExpr.new(k, v, coll, nil, ve, cond, false, false)
        end
        items = []
        skip_space
        until accept("]")
          items << parse_expr
          accept(",")
          skip_space
        end
        @depth -= 1
        Tuple.new(items)
      end

      def parse_object
        @i += 1
        @depth += 1
        if kw?("for")
          expect_kw("for")
          k, v, coll = for_head
          ke = parse_expr
          expect("=>")
          ve = parse_expr
          group = accept("...")
          cond = kw?("if") ? (expect_kw("if") && parse_expr) : nil
          expect("}")
          @depth -= 1
          return ForExpr.new(k, v, coll, ke, ve, cond, group, true)
        end
        pairs = []
        skip_space
        until accept("}")
          key = if @s[@i]&.match?(/[A-Za-z_]/) && @s[@i..].match?(/\A[A-Za-z_][A-Za-z0-9_-]*\s*[=:]/)
                  Lit.new(ident)
                else
                  parse_expr
                end
          skip_space
          @s[@i] == "=" || @s[@i] == ":" ? @i += 1 : error("expected = or : in an object")
          pairs << [key, parse_expr]
          accept(",")
          skip_space
        end
        @depth -= 1
        Obj.new(pairs)
      end

      # --- templates ---------------------------------------------------------------------

      def parse_template_string
        @i += 1 # "
        parts = template_parts(->(s, i) { s[i] == '"' }, quoted: true)
        @i += 1
        Template.new(parts)
      end

      def parse_heredoc
        m = @s[@i..].match(/\A<<(-?)([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n/) or error("bad heredoc")
        indent = m[1] == "-"
        tag = m[2]
        @i += m[0].size
        start = @i
        close = @s[start..].match(/^[ \t]*#{tag}[ \t]*$/) or error("unterminated heredoc #{tag}")
        text = @s[start, close.begin(0)]
        @i = start + close.end(0)
        if indent
          lines = text.lines
          n = lines.reject { it.strip.empty? }.map { it[/\A[ \t]*/].size }.min || 0
          text = lines.map { it.strip.empty? ? it.sub(/\A[ \t]*/, "") : it[n..] }.join
        end
        sub = Parser.new(text, @file)
        parts = sub.send(:template_parts, ->(_s, i) { i >= text.size }, quoted: false)
        Template.new(parts)
      end

      # Reads template parts until `stop` is true (does not consume the stop character).
      def template_parts(stop, quoted:)
        parts = []
        buf = +""
        flush = -> { parts << buf.dup unless buf.empty?; buf.clear }
        until stop.(@s, @i)
          error("unterminated string") if eof?
          c = @s[@i]
          if quoted && c == "\\"
            e = @s[@i + 1]
            @i += 2
            case e
            when "n" then buf << "\n"
            when "t" then buf << "\t"
            when "r" then buf << "\r"
            when '"' then buf << '"'
            when "\\" then buf << "\\"
            when "u" then buf << @s[@i, 4].to_i(16).chr(Encoding::UTF_8); @i += 4
            when "U" then buf << @s[@i, 8].to_i(16).chr(Encoding::UTF_8); @i += 8
            else buf << "\\" << e.to_s
            end
          elsif @s[@i, 3] == "$${" || @s[@i, 3] == "%%{"
            buf << c << "{"
            @i += 3
          elsif @s[@i, 2] == "${"
            flush.()
            @i += 2
            @i += 1 if @s[@i] == "~"
            @depth += 1
            e = parse_expr
            skip_space
            @i += 1 if @s[@i] == "~"
            expect("}")
            @depth -= 1
            parts << Interp.new(e)
          elsif @s[@i, 2] == "%{"
            flush.()
            parts << parse_directive(stop, quoted)
          else
            buf << c
            @i += 1
          end
        end
        flush.()
        parts
      end

      def directive_head
        @i += 2
        @i += 1 if @s[@i] == "~"
        @depth += 1
        skip_space
      end

      def directive_end
        skip_space
        @i += 1 if @s[@i] == "~"
        expect("}")
        @depth -= 1
      end

      def at_directive?(kw) = @s[@i..].match?(/\A%\{~?\s*#{kw}\b/)

      def parse_directive(stop, quoted)
        directive_head
        if kw?("if")
          expect_kw("if")
          cond = parse_expr
          directive_end
          inner_stop = ->(s, i) { stop.(s, i) || (s[i, 2] == "%{" && (at_directive?("else") || at_directive?("endif"))) }
          a = template_parts(inner_stop, quoted:)
          b = []
          if at_directive?("else")
            directive_head
            expect_kw("else")
            directive_end
            b = template_parts(->(s, i) { stop.(s, i) || (s[i, 2] == "%{" && at_directive?("endif")) }, quoted:)
          end
          directive_head
          expect_kw("endif")
          directive_end
          IfDir.new(cond, a, b)
        elsif kw?("for")
          expect_kw("for")
          a = ident
          b = accept(",") ? ident : nil
          expect_kw("in")
          coll = parse_expr
          directive_end
          inner = template_parts(->(s, i) { stop.(s, i) || (s[i, 2] == "%{" && at_directive?("endfor")) }, quoted:)
          directive_head
          expect_kw("endfor")
          directive_end
          b ? ForDir.new(a, b, coll, inner) : ForDir.new(nil, a, coll, inner)
        else
          error("unknown template directive")
        end
      end
    end
  end
end

# frozen_string_literal: true

module Iamreach
  # Takes each Deny statement out in turn and sees whether any result changes.
  # Classes, first match wins:
  #   :needed       the result changes with the Allows as they are
  #   :if_widened   the result changes when every Allow's resources become "*"
  #   :if_broken    the result changes when the unverified assumptions fail
  #                 (unverified API requirements left out, unread policies read as Allow "*")
  #   :in_move      it matches a request of some move, but changes nothing alone
  #   :outside      it matches no request of any move (outside the model)
  # This is advisory and done by the Ruby search only (Lean does not check it).
  class DenyClassifier
    Entry = Data.define(:stmt, :owner, :klass)
    CLASSES = %i[needed if_widened if_broken in_move outside].freeze

    def initialize(model)
      @model = model
    end

    # [[Stmt or RStmt, owner text (L)]]
    def denies
      out = []
      @model.principals.each do |p|
        next if p.synthetic?

        owner = L.new(p.label, p.label(:ja))
        p.deny.each { out << [it, owner] }
        p.boundary&.deny&.each { out << [it, L.new("boundary of #{p.label}", "#{p.label(:ja)}の boundary")] }
        p.trust.deny.each { out << [it, L.new("trust policy of #{p.label}", "#{p.label(:ja)}の信頼ポリシー")] }
      end
      @model.scps.each_with_index { |l, i| l.deny.each { out << [it, L.new("SCP level #{i + 1}", "SCP の #{i + 1} 段目")] } }
      @model.buckets.each { |b| b.policy.deny.each { out << [it, L.new("bucket policy of #{b.name}", "#{b.name} のバケットポリシー")] } }
      @model.keys.each { |k| k.policy.deny.each { out << [it, L.new("key policy of #{k.name}", "#{k.name} のキーポリシー")] } }
      out.uniq { it.first.object_id }
    end

    def starts = @model.starts

    def in_move?(stmt) = !dirty_moves(stmt).empty?

    # Moves with a request (all API calls, as without `weak`) that the statement matches as a Deny.
    def dirty_moves(stmt)
      @plain ||= Search.new(@model)
      @plain.moves_denied_by(stmt)
    end

    # Principals for which `stmt` counts in every request: it is in their own policies, their
    # boundary, or an SCP that applies to them. (In other requests it counts only from the
    # resource policy of the move.)
    def owners(stmt)
      has = ->(stmts) { stmts&.any? { it.equal?(stmt) } }
      scp = @model.scps.any? { has.(it.deny) }
      @model.principals.each_index.select do |i|
        p = @model.principals[i]
        has.(p.deny) || has.(p.boundary&.deny) || (p.scp && scp)
      end.to_set
    end

    # Does leaving out the statement `stmt` change any violation, in the variant `opts`?
    # Only base_enabled?(p, m) of a dirty move m can change, and only when the statement counts
    # for p (an owner) or sits in a resource policy of m. Leaving out a Deny only makes moves
    # possible, so a start's reached sets stay closed (and its result stays) unless such a move
    # becomes possible for a principal it reaches; only those starts are searched again.
    def changes?(stmt, dirty, **opts)
      base, results = (@bases ||= {})[opts] ||= begin
        s = Search.new(@model, **opts)
        [s, starts.to_h { [it, s.run(it)] }]
      end
      own = owners(stmt)
      in_rp = dirty.select { |m| @plain.reqs(m).any? { |r| r.rp.deny.any? { it.equal?(stmt) } } }
      # For an owner, every dirty move can change; for anyone else, only those of in_rp (a part of dirty).
      s = Search.new(@model, skip: Set[stmt].compare_by_identity, reuse: base, **opts,
                             dirty: ->(p) { own.include?(p) ? dirty : in_rp })
      results.any? do |st, r|
        ds = r.data.to_h { [it, true] }
        next false unless r.principals.any? do |p|
          (own.include?(p) ? dirty : in_rp).any? { |m| !base.enabled?(p, ds, m) && s.enabled?(p, ds, m) }
        end

        s.run(st).violations.map(&:item).to_set != r.violations.map(&:item).to_set
      end
    end

    def run
      denies.map do |stmt, owner|
        dirty = dirty_moves(stmt)
        klass = if dirty.empty? then :outside
                elsif changes?(stmt, dirty) then :needed
                elsif changes?(stmt, dirty, widen: true) then :if_widened
                elsif changes?(stmt, dirty, weak: true) then :if_broken
                else :in_move
                end
        Entry.new(stmt, owner, klass)
      end
    end
  end
end
